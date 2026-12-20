import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import {
  classifyIp,
  createPinnedFetch,
  OutboundBlockedError,
  parseIpv6,
  resolvePermittedAddresses,
} from '../../app/Guardian/outbound'

describe('address classification', () => {
  it('parses IPv6 forms, including embedded IPv4 and zone ids', () => {
    expect(parseIpv6('::1')).toEqual([0, 0, 0, 0, 0, 0, 0, 1])
    expect(parseIpv6('::ffff:10.0.0.1')).toEqual([0, 0, 0, 0, 0, 0xFFFF, 0x0A00, 0x0001])
    expect(parseIpv6('fe80::1%en0')).toEqual([0xFE80, 0, 0, 0, 0, 0, 0, 1])
    expect(parseIpv6('2001:db8:0:0:0:0:0:1')).toEqual([0x2001, 0xDB8, 0, 0, 0, 0, 0, 1])
    expect(parseIpv6('1::2::3')).toBeNull()
    expect(parseIpv6('12345::')).toBeNull()
    expect(parseIpv6('1:2:3:4:5:6:7')).toBeNull()
  })

  it.each([
    ['0.0.0.0', 'blocked'],
    ['169.254.169.254', 'blocked'],
    ['224.0.0.1', 'blocked'],
    ['255.255.255.255', 'blocked'],
    ['::', 'blocked'],
    ['fe80::1', 'blocked'],
    ['ff02::1', 'blocked'],
    ['fd00:ec2::254', 'blocked'],
    ['::ffff:169.254.169.254', 'blocked'],
    ['::ffff:a9fe:a9fe', 'blocked'],
    ['64:ff9b::a9fe:a9fe', 'blocked'],
    ['2002:a9fe:a9fe::', 'blocked'],
    ['10.1.2.3', 'private'],
    ['127.0.0.1', 'private'],
    ['172.31.255.255', 'private'],
    ['192.168.1.1', 'private'],
    ['100.64.0.1', 'private'],
    ['192.0.0.8', 'private'],
    ['198.18.0.1', 'private'],
    ['::1', 'private'],
    ['fd12:3456::1', 'private'],
    ['::ffff:127.0.0.1', 'private'],
    ['64:ff9b::7f00:1', 'private'],
    ['8.8.8.8', 'public'],
    ['172.32.0.1', 'public'],
    ['2606:4700:4700::1111', 'public'],
    ['64:ff9b::808:808', 'public'],
  ])('classifies %s as %s', (address, expected) => {
    expect(classifyIp(address)).toBe(expected as never)
  })

  it('returns null for names and shorthand that are not dotted quads', () => {
    expect(classifyIp('example.com')).toBeNull()
    expect(classifyIp('127.1')).toBeNull()
  })
})

describe('resolvePermittedAddresses', () => {
  it('refuses localhost and private literals unless private networks are allowed', async () => {
    await expect(resolvePermittedAddresses('localhost', { allowPrivateNetworks: false })).rejects.toBeInstanceOf(OutboundBlockedError)
    await expect(resolvePermittedAddresses('10.0.0.5', { allowPrivateNetworks: false })).rejects.toBeInstanceOf(OutboundBlockedError)
    expect((await resolvePermittedAddresses('10.0.0.5', { allowPrivateNetworks: true }))[0]!.address).toBe('10.0.0.5')
  })

  it('refuses metadata addresses even when private networks are allowed', async () => {
    await expect(resolvePermittedAddresses('169.254.169.254', { allowPrivateNetworks: true })).rejects.toBeInstanceOf(OutboundBlockedError)
    await expect(resolvePermittedAddresses('[fd00:ec2::254]', { allowPrivateNetworks: true })).rejects.toBeInstanceOf(OutboundBlockedError)
  })
})

describe('createPinnedFetch', () => {
  let server: ReturnType<typeof Bun.serve>
  let base: string

  beforeAll(() => {
    server = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      async fetch(req) {
        const url = new URL(req.url)
        if (url.pathname === '/redirect')
          return new Response(null, { status: 302, headers: { Location: 'http://169.254.169.254/latest/meta-data/' } })
        if (url.pathname === '/slow') {
          await Bun.sleep(2_000)
          return new Response('late')
        }
        if (url.pathname === '/big')
          return new Response('x'.repeat(4096))
        return new Response(`${req.method} ${await req.text()}`, { headers: { 'X-Probe': 'yes' } })
      },
    })
    base = `http://127.0.0.1:${server.port}`
  })

  afterAll(() => {
    server.stop(true)
  })

  it('refuses a private destination by default', async () => {
    const pinned = createPinnedFetch({ policy: { allowPrivateNetworks: false } })
    await expect(pinned(`${base}/`)).rejects.toBeInstanceOf(OutboundBlockedError)
  })

  it('refuses a name that resolves to a private address, checked at connect time', async () => {
    const pinned = createPinnedFetch({ policy: { allowPrivateNetworks: false } })
    await expect(pinned(`http://localhost:${server.port}/`)).rejects.toBeInstanceOf(OutboundBlockedError)
  })

  it('delivers to an allowed destination with method, body and headers intact', async () => {
    const pinned = createPinnedFetch({ policy: { allowPrivateNetworks: true } })
    const res = await pinned(`${base}/echo`, { method: 'POST', body: 'payload', headers: { 'Content-Type': 'text/plain' } })
    expect(res.status).toBe(200)
    expect(res.headers.get('x-probe')).toBe('yes')
    expect(await res.text()).toBe('POST payload')
  })

  it('returns a redirect instead of following it', async () => {
    const pinned = createPinnedFetch({ policy: { allowPrivateNetworks: true } })
    const res = await pinned(`${base}/redirect`)
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toContain('169.254.169.254')
  })

  it('enforces the deadline and the response size cap', async () => {
    const pinned = createPinnedFetch({ policy: { allowPrivateNetworks: true }, timeoutMs: 200, maxResponseBytes: 1024 })
    await expect(pinned(`${base}/slow`)).rejects.toThrow(/timed out/)
    await expect(pinned(`${base}/big`)).rejects.toThrow(/exceeded 1024 bytes/)
  })

  it('honours an abort signal', async () => {
    const pinned = createPinnedFetch({ policy: { allowPrivateNetworks: true } })
    await expect(pinned(`${base}/slow`, { signal: AbortSignal.timeout(100) })).rejects.toBeDefined()
  })
})
