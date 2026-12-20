/**
 * The one way dashboard pages call the operator API. It checks the status before it trusts the
 * body, so a failed request is an error with the server's own message rather than a JSON parse
 * error or a half-read success, and it names the failures an operator can act on.
 *
 * A page is signed in by its cookie, so every change it sends must carry the CSRF token the server
 * planted in the readable `X-CSRF-Token` cookie (the framework's double-submit check). A token that
 * has expired while the page stood open is refreshed once and the request sent again.
 */
import { withCsrfHeader } from '@stacksjs/browser/composables/csrf'

export class OperatorApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message)
    this.name = 'OperatorApiError'
  }
}

export interface OperatorRequest extends Omit<RequestInit, 'body'> {
  /** Sent as the JSON body. */
  json?: unknown
}

type ErrorBody = { error?: unknown, message?: unknown, code?: unknown } | null

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/** Whether the server refused the request for its CSRF token rather than for what it asked. */
function isCsrfRefusal(status: number, body: ErrorBody): boolean {
  if (status === 419)
    return true
  if (status !== 403 || !body)
    return false
  return body.code === 'CSRF_MISMATCH' || /csrf/i.test(String(body.message ?? body.error ?? ''))
}

function failureMessage(status: number, body: ErrorBody): string {
  if (isCsrfRefusal(status, body))
    return 'This page was open too long to send changes safely. Reload it and try again.'
  // An HttpError answers with the status name in `error` and the reason in `message`; a route that
  // answers by hand puts the reason in `error`.
  const said = typeof body?.message === 'string' && body.message ? body.message : typeof body?.error === 'string' ? body.error : ''
  if (said)
    return said
  if (status === 401)
    return 'Your session has ended. Sign in again to continue.'
  if (status === 403)
    return 'Your role does not allow this.'
  if (status === 429)
    return 'Too many requests. Wait a moment and try again.'
  return `The request failed (${status}).`
}

/** Ask the server for a fresh CSRF cookie, as the framework's own clients do. */
async function refreshCsrfCookie(): Promise<boolean> {
  try {
    const res = await fetch('/', { method: 'HEAD', credentials: 'same-origin', headers: { 'X-Stacks-Csrf-Refresh': '1' } })
    return res.ok
  }
  catch {
    return false
  }
}

async function send(path: string, init: RequestInit, json: unknown): Promise<{ res: Response, text: string, body: unknown }> {
  const method = (init.method ?? 'GET').toUpperCase()
  const base: Record<string, string> = { Accept: 'application/json' }
  if (json !== undefined)
    base['Content-Type'] = 'application/json'
  const headers = new Headers(init.headers)
  for (const [name, value] of Object.entries(SAFE_METHODS.has(method) ? base : withCsrfHeader(base)))
    headers.set(name, value)

  let res: Response
  try {
    res = await fetch(path, { credentials: 'same-origin', ...init, headers, body: json === undefined ? undefined : JSON.stringify(json) })
  }
  catch {
    throw new OperatorApiError('Guardian could not be reached. Check the connection and try again.', 0)
  }
  const text = await res.text()
  let body: unknown = null
  if (text) {
    try {
      body = JSON.parse(text)
    }
    catch {
      body = null
    }
  }
  return { res, text, body }
}

/** Call an operator API route and return its JSON, or throw an OperatorApiError saying why not. */
export async function operatorApi<T = unknown>(path: string, request: OperatorRequest = {}): Promise<T> {
  const { json, ...init } = request
  let answer = await send(path, init, json)
  const method = (init.method ?? 'GET').toUpperCase()
  if (!answer.res.ok && !SAFE_METHODS.has(method) && isCsrfRefusal(answer.res.status, answer.body as ErrorBody) && await refreshCsrfCookie())
    answer = await send(path, init, json)

  const { res, text, body } = answer
  if (!res.ok)
    throw new OperatorApiError(failureMessage(res.status, body as ErrorBody), res.status)
  if (text && body === null)
    throw new OperatorApiError('Guardian answered with something other than JSON.', res.status)
  return body as T
}

/** The message to show for anything a handler caught. */
export function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}
