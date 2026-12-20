import { describe, expect, it } from 'bun:test'
import { parseAgentHandshake } from '../../app/Desktop/launcher'
import { createLoopbackGuard, LAUNCH_PATH } from '../../app/Desktop/loopback-guard'

const PORT = 47123
const BASE = `http://127.0.0.1:${PORT}`

function request(path: string, init: { method?: string, headers?: Record<string, string> } = {}): Request {
  return new Request(`${BASE}${path}`, {
    method: init.method ?? 'GET',
    headers: { host: `127.0.0.1:${PORT}`, ...init.headers },
  })
}

/** Opens a fresh launch URL and returns the session cookie it sets. */
function signIn(guard: ReturnType<typeof createLoopbackGuard>): string {
  const launch = new URL(guard.launchUrl(guard.mintLaunchToken(), '/dashboard'))
  const res = guard.check(request(`${launch.pathname}${launch.search}`))!
  expect(res.status).toBe(303)
  expect(res.headers.get('location')).toBe('/dashboard')
  const cookie = res.headers.get('set-cookie')!
  expect(cookie).toContain('HttpOnly')
  expect(cookie).toContain('SameSite=Strict')
  return cookie.split(';')[0]!
}

describe('desktop agent loopback guard', () => {
  it('refuses a request without the session cookie', () => {
    const guard = createLoopbackGuard({ port: () => PORT })
    expect(guard.check(request('/api/desktop/status'))?.status).toBe(403)
    expect(guard.check(request('/api/desktop/watch/toggle', { method: 'POST', headers: { 'content-type': 'text/plain' } }))?.status).toBe(403)
  })

  it('admits the window after it opens its launch URL, and only once per token', () => {
    let at = 1_000
    const guard = createLoopbackGuard({ port: () => PORT, now: () => at })
    const token = guard.mintLaunchToken()
    const launch = new URL(guard.launchUrl(token, '/app/tray'))
    const first = guard.check(request(`${launch.pathname}${launch.search}`))!
    expect(first.status).toBe(303)
    const cookie = first.headers.get('set-cookie')!.split(';')[0]!

    expect(guard.check(request('/api/desktop/status', { headers: { cookie } }))).toBeNull()
    expect(guard.check(request(`${launch.pathname}${launch.search}`))?.status).toBe(403)

    const late = guard.mintLaunchToken()
    at += 61_000
    const lateUrl = new URL(guard.launchUrl(late, '/'))
    expect(guard.check(request(`${lateUrl.pathname}${lateUrl.search}`))?.status).toBe(403)
  })

  it('never redirects off the agent after launch', () => {
    const guard = createLoopbackGuard({ port: () => PORT })
    for (const next of ['//evil.test/x', 'https://evil.test', '/\\evil.test'])
      expect(new URL(guard.launchUrl(guard.mintLaunchToken(), next)).searchParams.get('next')).toBe('/')
    const token = guard.mintLaunchToken()
    const res = guard.check(request(`${LAUNCH_PATH}?launch=${token}&next=${encodeURIComponent('//evil.test')}`))!
    expect(res.headers.get('location')).toBe('/')
  })

  it('refuses a rebinding host name, another loopback alias and another port', () => {
    const guard = createLoopbackGuard({ port: () => PORT })
    const cookie = signIn(guard)
    for (const host of [`rebind.evil.test:${PORT}`, `127.0.0.2:${PORT}`, `[::1]:${PORT}`, '127.0.0.1:1', '127.0.0.1'])
      expect(guard.check(request('/api/desktop/status', { headers: { host, cookie } }))?.status).toBe(403)
    expect(guard.check(request('/api/desktop/status', { headers: { host: `localhost:${PORT}`, cookie } }))).toBeNull()
  })

  it('refuses a same-site page on another loopback port even when its browser sends the cookie', () => {
    const guard = createLoopbackGuard({ port: () => PORT })
    const cookie = signIn(guard)
    const fromOtherPort = { cookie, 'origin': 'http://127.0.0.1:3000', 'sec-fetch-site': 'same-site' }
    expect(guard.check(request('/api/desktop/watch/toggle', { method: 'POST', headers: fromOtherPort }))?.status).toBe(403)
    expect(guard.check(request('/api/desktop/watch/toggle', { method: 'POST', headers: { cookie, origin: 'null' } }))?.status).toBe(403)
    expect(guard.check(request('/api/desktop/watch/toggle', { method: 'POST', headers: { cookie, 'sec-fetch-site': 'cross-site' } }))?.status).toBe(403)
    expect(guard.check(request('/api/desktop/watch/toggle', { method: 'POST', headers: { cookie, 'origin': BASE, 'sec-fetch-site': 'same-origin' } }))).toBeNull()
  })

  it('does not accept a cookie from another launch', () => {
    const first = createLoopbackGuard({ port: () => PORT })
    const second = createLoopbackGuard({ port: () => PORT })
    const cookie = signIn(first)
    expect(second.check(request('/api/desktop/status', { headers: { cookie } }))?.status).toBe(403)
  })
})

describe('agent handshake line', () => {
  it('parses the ready line and rejects anything else', () => {
    const line = `GUARDIAN_AGENT_READY ${JSON.stringify({ port: PORT, windowUrl: `${BASE}/native/launch?launch=a`, trayUrl: `${BASE}/native/launch?launch=b` })}`
    expect(parseAgentHandshake(line)).toEqual({ port: PORT, windowUrl: `${BASE}/native/launch?launch=a`, trayUrl: `${BASE}/native/launch?launch=b` })
    expect(parseAgentHandshake('GUARDIAN_AGENT_PORT=47123')).toBeNull()
    expect(parseAgentHandshake('GUARDIAN_AGENT_READY {"port":0,"windowUrl":"x","trayUrl":"y"}')).toBeNull()
    expect(parseAgentHandshake('GUARDIAN_AGENT_READY not json')).toBeNull()
  })
})
