/**
 * Outbound URL SSRF validator (#58) protecting alert webhook dispatch and federated
 * `zig-waf` controller connections.
 *
 * Unconditionally rejects non-HTTP(S) schemes, embedded credentials, link-local ranges,
 * unspecified addresses, and cloud instance metadata hosts. Private RFC1918 / loopback
 * ranges can be permitted explicitly (for internal VPC controllers or local tests) via
 * `allowPrivateNetworks`.
 */
import { HttpError } from '@stacksjs/error-handling'

export interface OutboundUrlOptions {
  /** Allow loopback and RFC1918/ULA private addresses (metadata & link-local remain blocked). */
  allowPrivateNetworks?: boolean
  fieldName?: string
}

const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'metadata.aws.internal',
  'instance-data',
  '169.254.169.254',
  '169.254.170.2',
  'fd00:ec2::254',
])

function normalizeHost(rawHost: string): string {
  let host = rawHost.trim().toLowerCase()
  if (host.startsWith('[') && host.endsWith(']'))
    host = host.slice(1, -1)
  while (host.endsWith('.'))
    host = host.slice(0, -1)
  return host
}

function parseIpv4(host: string): [number, number, number, number] | null {
  // Handle IPv4-mapped IPv6 addresses like ::ffff:169.254.169.254 or ::ffff:a9fe:a9fe
  if (host.startsWith('::ffff:')) {
    const tail = host.slice(7)
    if (tail.includes('.'))
      return parseIpv4(tail)
    const hexParts = tail.split(':')
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16)
      const lo = Number.parseInt(hexParts[1]!, 16)
      if (Number.isFinite(hi) && Number.isFinite(lo))
        return [(hi >> 8) & 0xFF, hi & 0xFF, (lo >> 8) & 0xFF, lo & 0xFF]
    }
  }

  const parts = host.split('.')
  if (parts.length !== 4)
    return null
  const octets: number[] = []
  for (const part of parts) {
    if (!/^\d+$/.test(part))
      return null
    const n = Number(part)
    if (!Number.isInteger(n) || n < 0 || n > 255)
      return null
    octets.push(n)
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!]
}

function isLinkLocalOrMetadataIpv6(host: string): boolean {
  if (!host.includes(':'))
    return false
  const compact = host.toLowerCase()
  if (compact === '::' || compact === '0:0:0:0:0:0:0:0')
    return true
  if (compact === 'fd00:ec2::254')
    return true
  // Link-local fe80::/10 (fe80..febf)
  const firstHextet = compact.split(':')[0] ?? ''
  if (/^fe[89ab][0-9a-f]?$/i.test(firstHextet))
    return true
  return false
}

function isPrivateOrLoopbackIpv6(host: string): boolean {
  if (!host.includes(':'))
    return false
  const compact = host.toLowerCase()
  if (compact === '::1' || compact === '0:0:0:0:0:0:0:1')
    return true
  // Unique Local Addresses fc00::/7 (fc00..fdff)
  const firstHextet = compact.split(':')[0] ?? ''
  if (/^f[cd][0-9a-f]{2}$/i.test(firstHextet))
    return true
  return false
}

export function validateOutboundUrl(rawUrl: string, options: OutboundUrlOptions = {}): URL {
  const field = options.fieldName ?? 'URL'
  const trimmed = String(rawUrl ?? '').trim()
  if (!trimmed)
    throw new HttpError(422, `${field} is required`)

  let parsed: URL
  try {
    parsed = new URL(trimmed)
  }
  catch {
    throw new HttpError(422, `${field} is not a valid URL`)
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')
    throw new HttpError(422, `${field} must use http:// or https://`)

  if (parsed.username || parsed.password)
    throw new HttpError(422, `${field} must not embed credentials`)

  const host = normalizeHost(parsed.hostname)
  if (!host)
    throw new HttpError(422, `${field} must specify a hostname`)

  if (BLOCKED_METADATA_HOSTS.has(host))
    throw new HttpError(422, `${field} targets a blocked cloud metadata endpoint`)

  const ipv4 = parseIpv4(host)
  if (ipv4) {
    const [a, b] = ipv4
    // Unspecified 0.0.0.0/8 and link-local / cloud metadata 169.254.0.0/16 are NEVER allowed
    if (a === 0)
      throw new HttpError(422, `${field} targets an unspecified network address`)
    if (a === 169 && b === 254)
      throw new HttpError(422, `${field} targets a blocked link-local or metadata address`)

    const allowPrivate = options.allowPrivateNetworks
      ?? (process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS === 'true' || process.env.NODE_ENV === 'test')

    if (!allowPrivate) {
      const isPrivate = a === 10
        || a === 127
        || (a === 172 && b >= 16 && b <= 31)
        || (a === 192 && b === 168)
        || (a === 100 && b >= 64 && b <= 127)
      if (isPrivate)
        throw new HttpError(422, `${field} targets a private or loopback IP address`)
    }
  }
  else {
    if (isLinkLocalOrMetadataIpv6(host))
      throw new HttpError(422, `${field} targets a blocked IPv6 link-local or metadata address`)

    const allowPrivate = options.allowPrivateNetworks
      ?? (process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS === 'true' || process.env.NODE_ENV === 'test')

    if (!allowPrivate) {
      if (host === 'localhost' || host.endsWith('.localhost') || isPrivateOrLoopbackIpv6(host))
        throw new HttpError(422, `${field} targets a private or loopback hostname`)
    }
  }

  return parsed
}
