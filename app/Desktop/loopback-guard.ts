/**
 * Access control for the desktop agent's loopback HTTP server.
 *
 * The agent can turn off real-time protection, restore quarantined files and read the
 * enrolment, so only the window the launcher opened may call it. Being on 127.0.0.1 is not
 * enough:
 *
 * - any web page can send a simple cross-site POST to a loopback port;
 * - a DNS-rebinding page reaches it under its own host name;
 * - another user on the same Mac can connect to it.
 *
 * So every request must:
 * - name this server in its Host header (`127.0.0.1:<port>` or `localhost:<port>`);
 * - carry this launch's session cookie, which is HttpOnly and SameSite=Strict and changes on
 *   every launch;
 * - not come from another origin. SameSite does not separate ports, so a page served from
 *   another port on 127.0.0.1 is same-site and would still send the cookie. `Origin` and
 *   `Sec-Fetch-Site` tell those apart.
 *
 * The window gets the cookie by opening a launch URL that carries a single-use token. The
 * token is minted here and handed to the launcher over the agent's stdout pipe, so it never
 * appears in an environment or on disk.
 *
 * The cookie and Host checks are the framework's own (`@stacksjs/desktop-build`), the ones
 * its `macos.agent` server uses.
 */
import { timingSafeEqual } from 'node:crypto'
import { hasSessionCookie, isAgentHost, newAgentToken, sessionCookie } from '@stacksjs/desktop-build/agent'

export const LAUNCH_PATH = '/native/launch'
const DEFAULT_COOKIE = 'guardian_agent'
const DEFAULT_LAUNCH_TTL_MS = 60_000

export interface LoopbackGuardOptions {
  /** The bound port, known only once the server is listening. */
  port: () => number
  cookieName?: string
  /** How long a minted launch token stays usable. */
  launchTtlMs?: number
  now?: () => number
}

export interface LoopbackGuard {
  /** A single-use token that `launchUrl` turns into the session cookie. */
  mintLaunchToken: () => string
  /** The URL a window opens to get the session cookie and land on `next`. */
  launchUrl: (token: string, next: string) => string
  /**
   * The response to send instead of handling the request: the launch redirect, or a 403.
   * `null` means the request may be handled.
   */
  check: (request: Request) => Response | null
}

function forbidden(reason: string): Response {
  return Response.json({ error: 'Forbidden', message: reason }, { status: 403, headers: { 'Cache-Control': 'no-store' } })
}

function sameToken(a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}

/** A same-origin path to land on after launch. Anything else lands on `/`. */
function safeNext(next: string | null): string {
  if (!next || !next.startsWith('/') || next.startsWith('//') || next.includes('\\'))
    return '/'
  return next
}

export function createLoopbackGuard(options: LoopbackGuardOptions): LoopbackGuard {
  const cookieName = options.cookieName ?? DEFAULT_COOKIE
  const ttlMs = options.launchTtlMs ?? DEFAULT_LAUNCH_TTL_MS
  const now = options.now ?? Date.now
  const sessionToken = newAgentToken()
  const pending = new Map<string, number>()

  function consume(offered: string | null): boolean {
    if (!offered)
      return false
    const at = now()
    for (const [token, expires] of pending) {
      if (expires < at)
        pending.delete(token)
    }
    for (const [token, expires] of pending) {
      if (sameToken(token, offered)) {
        pending.delete(token)
        return expires >= at
      }
    }
    return false
  }

  function ownOrigins(): string[] {
    const port = options.port()
    return [`http://127.0.0.1:${port}`, `http://localhost:${port}`]
  }

  return {
    mintLaunchToken() {
      const token = newAgentToken()
      pending.set(token, now() + ttlMs)
      return token
    },

    launchUrl(token, next) {
      const url = new URL(`http://127.0.0.1:${options.port()}${LAUNCH_PATH}`)
      url.searchParams.set('launch', token)
      url.searchParams.set('next', safeNext(next))
      return url.toString()
    },

    check(request) {
      if (!isAgentHost(request.headers.get('host'), options.port()))
        return forbidden('This agent answers only on its own loopback address.')

      const origin = request.headers.get('origin')
      if (origin !== null && !ownOrigins().includes(origin))
        return forbidden('Requests from other origins are refused.')

      const fetchSite = request.headers.get('sec-fetch-site')
      if (fetchSite !== null && fetchSite !== 'same-origin' && fetchSite !== 'none')
        return forbidden('Requests from other sites are refused.')

      const url = new URL(request.url)
      if (url.pathname === LAUNCH_PATH) {
        if (request.method !== 'GET')
          return forbidden('Open the launch URL with GET.')
        if (!consume(url.searchParams.get('launch')))
          return forbidden('This launch link is not valid.')
        return new Response(null, {
          status: 303,
          headers: {
            'Location': safeNext(url.searchParams.get('next')),
            'Set-Cookie': sessionCookie(cookieName, sessionToken),
            'Cache-Control': 'no-store',
          },
        })
      }

      if (!hasSessionCookie(request, cookieName, sessionToken))
        return forbidden('Open Guardian from its launcher.')
      return null
    },
  }
}
