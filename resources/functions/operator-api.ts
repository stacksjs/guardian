/**
 * The one way dashboard pages call the operator API. It checks the status before it trusts the
 * body, so a failed request is an error with the server's own message rather than a JSON parse
 * error or a half-read success, and it names the failures an operator can act on.
 */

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

function failureMessage(status: number, body: { error?: unknown, message?: unknown } | null): string {
  const said = typeof body?.error === 'string' ? body.error : typeof body?.message === 'string' ? body.message : ''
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

/** Call an operator API route and return its JSON, or throw an OperatorApiError saying why not. */
export async function operatorApi<T = unknown>(path: string, request: OperatorRequest = {}): Promise<T> {
  const { json, ...init } = request
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  if (json !== undefined)
    headers.set('Content-Type', 'application/json')

  let res: Response
  try {
    res = await fetch(path, { ...init, headers, body: json === undefined ? undefined : JSON.stringify(json) })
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
  if (!res.ok)
    throw new OperatorApiError(failureMessage(res.status, body as { error?: unknown, message?: unknown } | null), res.status)
  if (text && body === null)
    throw new OperatorApiError('Guardian answered with something other than JSON.', res.status)
  return body as T
}

/** The message to show for anything a handler caught. */
export function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}
