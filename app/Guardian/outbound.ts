/**
 * Outbound HTTP for destinations an operator configures: alert webhooks and
 * the federated zig-waf controller.
 *
 * Checking a URL's hostname text is not enough to stop server-side request
 * forgery. A public name can resolve to a metadata or private address, DNS can
 * answer differently between the check and the connection (rebinding), and a
 * public endpoint can redirect to an internal one. This module closes all
 * three:
 *
 * - every address a name resolves to is classified, and one disallowed
 *   address rejects the destination;
 * - the classification runs inside the socket's own `lookup`, so the address
 *   that was checked is the address that is connected to (TLS still verifies
 *   the certificate against the original hostname);
 * - redirects are never followed, every request has a deadline, and response
 *   bodies are capped.
 */
import type { LookupAddress } from 'node:dns'
import dns from 'node:dns'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'

export type AddressClass = 'public' | 'private' | 'blocked'

export interface OutboundPolicy {
  /**
   * Allow loopback, RFC 1918, CGNAT, ULA and other non-public ranges. Link-local,
   * metadata, multicast, unspecified and reserved addresses stay blocked.
   */
  allowPrivateNetworks: boolean
}

/** Raised when a destination resolves to an address the policy does not allow. */
export class OutboundBlockedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'OutboundBlockedError'
  }
}

type Ipv4 = [number, number, number, number]

/** Dotted-quad IPv4 only; shorthand forms such as `127.1` are not addresses here. */
export function parseIpv4(address: string): Ipv4 | null {
  const parts = address.split('.')
  if (parts.length !== 4)
    return null
  const octets: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part))
      return null
    const n = Number(part)
    if (n > 255)
      return null
    octets.push(n)
  }
  return octets as Ipv4
}

/** Parse an IPv6 address (with `::`, an embedded dotted IPv4 tail, or a zone id) into 8 hextets. */
export function parseIpv6(address: string): number[] | null {
  let text = address.toLowerCase()
  const zone = text.indexOf('%')
  if (zone >= 0)
    text = text.slice(0, zone)
  if (!text.includes(':'))
    return null

  // An embedded dotted IPv4 tail (::ffff:10.0.0.1) is two hextets in disguise.
  const lastColon = text.lastIndexOf(':')
  const last = text.slice(lastColon + 1)
  if (last.includes('.')) {
    const v4 = parseIpv4(last)
    if (!v4)
      return null
    text = `${text.slice(0, lastColon + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`
  }

  const halves = text.split('::')
  if (halves.length > 2)
    return null
  const toHextets = (part: string): number[] | null => {
    if (part === '')
      return []
    const out: number[] = []
    for (const group of part.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(group))
        return null
      out.push(Number.parseInt(group, 16))
    }
    return out
  }
  const head = toHextets(halves[0]!)
  const tail = halves.length === 2 ? toHextets(halves[1]!) : []
  if (!head || !tail)
    return null
  if (halves.length === 1)
    return head.length === 8 ? head : null
  const explicit = head.length + tail.length
  if (explicit > 7)
    return null
  return [...head, ...Array.from({ length: 8 - explicit }, () => 0), ...tail]
}

function inIpv4(ip: Ipv4, base: Ipv4, prefix: number): boolean {
  const value = ((ip[0] << 24) >>> 0) + (ip[1] << 16) + (ip[2] << 8) + ip[3]
  const net = ((base[0] << 24) >>> 0) + (base[1] << 16) + (base[2] << 8) + base[3]
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0
  return ((value & mask) >>> 0) === ((net & mask) >>> 0)
}

const IPV4_BLOCKED: Array<[Ipv4, number]> = [
  [[0, 0, 0, 0], 8], // "this network", including the unspecified address
  [[169, 254, 0, 0], 16], // link-local, home of the cloud metadata endpoints
  [[224, 0, 0, 0], 4], // multicast
  [[240, 0, 0, 0], 4], // reserved, including limited broadcast
]

const IPV4_PRIVATE: Array<[Ipv4, number]> = [
  [[10, 0, 0, 0], 8],
  [[100, 64, 0, 0], 10], // carrier-grade NAT
  [[127, 0, 0, 0], 8],
  [[172, 16, 0, 0], 12],
  [[192, 0, 0, 0], 24], // IETF protocol assignments
  [[192, 0, 2, 0], 24], // documentation
  [[192, 88, 99, 0], 24], // 6to4 relay anycast
  [[192, 168, 0, 0], 16],
  [[198, 18, 0, 0], 15], // benchmarking
  [[198, 51, 100, 0], 24], // documentation
  [[203, 0, 113, 0], 24], // documentation
]

export function classifyIpv4(ip: Ipv4): AddressClass {
  if (IPV4_BLOCKED.some(([base, prefix]) => inIpv4(ip, base, prefix)))
    return 'blocked'
  if (IPV4_PRIVATE.some(([base, prefix]) => inIpv4(ip, base, prefix)))
    return 'private'
  return 'public'
}

function embeddedIpv4(h: number[], from: number): Ipv4 {
  return [h[from]! >> 8, h[from]! & 0xFF, h[from + 1]! >> 8, h[from + 1]! & 0xFF]
}

export function classifyIpv6(h: number[]): AddressClass {
  const zeroUntil = (n: number) => h.slice(0, n).every(x => x === 0)
  if (h.every(x => x === 0))
    return 'blocked' // unspecified
  if (zeroUntil(7) && h[7] === 1)
    return 'private' // loopback
  // IPv4-mapped ::ffff:0:0/96 and the deprecated IPv4-compatible ::/96
  if (zeroUntil(5) && (h[5] === 0xFFFF || h[5] === 0))
    return classifyIpv4(embeddedIpv4(h, 6))
  // NAT64 64:ff9b::/96 and the local-use 64:ff9b:1::/48 translate to IPv4
  if (h[0] === 0x64 && h[1] === 0xFF9B)
    return h[2] === 1 ? 'private' : classifyIpv4(embeddedIpv4(h, 6))
  // 6to4 2002::/16 carries an IPv4 address in bits 16-47
  if (h[0] === 0x2002)
    return classifyIpv4(embeddedIpv4(h, 1))
  if ((h[0]! & 0xFFC0) === 0xFE80)
    return 'blocked' // link-local
  if ((h[0]! & 0xFF00) === 0xFF00)
    return 'blocked' // multicast
  if (h[0] === 0xFD00 && h[1] === 0x0EC2 && h.slice(2, 7).every(x => x === 0) && h[7] === 0x254)
    return 'blocked' // AWS IMDS over IPv6
  if ((h[0]! & 0xFE00) === 0xFC00)
    return 'private' // unique local
  if ((h[0]! & 0xFFC0) === 0xFEC0)
    return 'private' // deprecated site-local
  if (h[0] === 0x2001 && h[1] === 0x0DB8)
    return 'private' // documentation
  if (h[0] === 0x2001 && h[1] === 0)
    return 'private' // Teredo: the embedded IPv4 is obfuscated, so treat it as non-public
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0)
    return 'private' // discard-only
  return 'public'
}

/** Classify an IP literal, or return null when `address` is not one. */
export function classifyIp(address: string): AddressClass | null {
  const bare = address.startsWith('[') && address.endsWith(']') ? address.slice(1, -1) : address
  const v4 = parseIpv4(bare)
  if (v4)
    return classifyIpv4(v4)
  const v6 = parseIpv6(bare)
  if (v6)
    return classifyIpv6(v6)
  return null
}

function assertPermitted(host: string, address: string, cls: AddressClass, policy: OutboundPolicy): void {
  if (cls === 'blocked')
    throw new OutboundBlockedError(`${host} resolves to ${address}, a link-local, metadata, multicast or reserved address`)
  if (cls === 'private' && !policy.allowPrivateNetworks)
    throw new OutboundBlockedError(`${host} resolves to ${address}, a private or loopback address`)
}

/**
 * Resolve `hostname` and return its addresses, refusing the destination when
 * any of them is not allowed. Checking every record, not just the first,
 * stops a name with one public and one internal answer from passing.
 */
export async function resolvePermittedAddresses(hostname: string, policy: OutboundPolicy): Promise<LookupAddress[]> {
  const host = hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname
  const literal = classifyIp(host)
  if (literal) {
    assertPermitted(host, host, literal, policy)
    return [{ address: host, family: net.isIPv6(host) ? 6 : 4 }]
  }
  const lower = host.toLowerCase().replace(/\.+$/, '')
  if (lower === 'localhost' || lower.endsWith('.localhost'))
    assertPermitted(host, host, 'private', policy)

  const addresses = await dns.promises.lookup(host, { all: true, verbatim: true })
  if (addresses.length === 0)
    throw new OutboundBlockedError(`${host} did not resolve to any address`)
  for (const entry of addresses)
    assertPermitted(host, entry.address, classifyIp(entry.address) ?? 'blocked', policy)
  return addresses
}

export interface PinnedFetchOptions {
  policy: OutboundPolicy
  /** Deadline for the whole exchange, connection to last body byte. */
  timeoutMs?: number
  /** Larger responses are aborted rather than buffered. */
  maxResponseBytes?: number
}

const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304])

function requestBody(body: unknown): string | Uint8Array | undefined {
  if (body === undefined || body === null)
    return undefined
  if (typeof body === 'string' || body instanceof Uint8Array)
    return body
  if (body instanceof ArrayBuffer)
    return new Uint8Array(body)
  if (ArrayBuffer.isView(body))
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength)
  throw new TypeError('Outbound requests accept string or byte bodies only')
}

/**
 * A `fetch` that only ever connects to addresses `policy` allows, never
 * follows redirects (a 3xx comes back as the response), enforces a deadline
 * and caps the response body.
 */
export function createPinnedFetch(options: PinnedFetchOptions): typeof fetch {
  const timeoutMs = options.timeoutMs ?? 10_000
  const maxResponseBytes = options.maxResponseBytes ?? 1024 * 1024

  const pinnedFetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url)
    if (url.protocol !== 'https:' && url.protocol !== 'http:')
      throw new OutboundBlockedError(`${url.protocol} URLs are not allowed`)
    if (url.username || url.password)
      throw new OutboundBlockedError('URLs with embedded credentials are not allowed')

    const hostname = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname
    // A literal address never reaches the socket's lookup, so check it here.
    // Names are checked again, authoritatively, inside lookup below.
    await resolvePermittedAddresses(hostname, options.policy)

    const headers: Record<string, string> = {}
    new Headers(init.headers).forEach((value, key) => {
      headers[key] = value
    })
    const body = requestBody(init.body)
    const transport = url.protocol === 'https:' ? https : http

    return await new Promise<Response>((resolve, reject) => {
      let settled = false
      const fail = (err: unknown) => {
        if (settled)
          return
        settled = true
        clearTimeout(timer)
        req.destroy()
        reject(err)
      }

      const req = transport.request({
        protocol: url.protocol,
        hostname,
        port: url.port || undefined,
        path: `${url.pathname}${url.search}`,
        method: (init.method ?? 'GET').toUpperCase(),
        headers,
        ...(url.protocol === 'https:' && !net.isIP(hostname) ? { servername: hostname } : {}),
        lookup: (name: string, lookupOptions: { all?: boolean }, callback: (...args: unknown[]) => void) => {
          resolvePermittedAddresses(name, options.policy).then(
            (addresses) => {
              if (lookupOptions?.all)
                callback(null, addresses)
              else
                callback(null, addresses[0]!.address, addresses[0]!.family)
            },
            err => callback(err),
          )
        },
      } as https.RequestOptions, (res) => {
        const chunks: Buffer[] = []
        let received = 0
        res.on('data', (chunk: Buffer) => {
          received += chunk.length
          if (received > maxResponseBytes) {
            fail(new Error(`Response from ${url.host} exceeded ${maxResponseBytes} bytes`))
            return
          }
          chunks.push(chunk)
        })
        res.on('error', fail)
        res.on('end', () => {
          if (settled)
            return
          settled = true
          clearTimeout(timer)
          const status = res.statusCode ?? 502
          const responseHeaders = new Headers()
          for (let i = 0; i + 1 < res.rawHeaders.length; i += 2)
            responseHeaders.append(res.rawHeaders[i]!, res.rawHeaders[i + 1]!)
          resolve(new Response(NULL_BODY_STATUSES.has(status) ? null : Buffer.concat(chunks), {
            status,
            statusText: res.statusMessage ?? '',
            headers: responseHeaders,
          }))
        })
      })

      const timer = setTimeout(() => fail(new Error(`Request to ${url.host} timed out after ${timeoutMs}ms`)), timeoutMs)
      req.on('error', fail)
      if (init.signal) {
        if (init.signal.aborted) {
          fail(init.signal.reason ?? new DOMException('Aborted', 'AbortError'))
          return
        }
        init.signal.addEventListener('abort', () => fail(init.signal!.reason ?? new DOMException('Aborted', 'AbortError')), { once: true })
      }
      req.end(body)
    })
  }
  return pinnedFetch as typeof fetch
}
