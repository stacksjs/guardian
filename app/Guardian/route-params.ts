import { HttpError } from '@stacksjs/error-handling'
import { readJsonBody } from '@stacksjs/router/body'

/**
 * The row id a path names, as the whole number it is written as: digits only, no sign, point,
 * exponent or hex prefix, so `1e3`, `0x10` and `1.5` name nothing rather than rows 1000, 16 and 1.
 * Anything else names no row, so it is the same 404 an id that does not exist gets.
 */
export function idParam(request: { params?: Record<string, unknown> }, what: string, name = 'id'): number {
  const value = String(request.params?.[name] ?? '')
  if (!/^[1-9]\d{0,14}$/.test(value))
    throw new HttpError(404, `${what} not found`)
  return Number(value)
}

/**
 * An optional text field of a request body: the text, or undefined when it is absent or null.
 * Any other type is a 422 naming the field, rather than String() turning an object into
 * "[object Object]" or a missing check failing on `.trim()` as a 500.
 */
export function textField(body: Record<string, unknown>, field: string): string | undefined {
  const value = body[field]
  if (value === undefined || value === null)
    return undefined
  if (typeof value !== 'string')
    throw new HttpError(422, `${field} must be text.`)
  return value
}

/** The largest body an operator request sends. */
export const OPERATOR_BODY_LIMIT = 256 * 1024

/** A query string parameter, or undefined when the request does not give it. */
export function queryParam(request: any, key: string): string | undefined {
  try {
    const url = new URL(request.url ?? 'http://localhost/')
    return url.searchParams.get(key) ?? undefined
  }
  catch {
    return undefined
  }
}

/** A whole number of at least 1 from the query string, absent when not given; anything else is a 422. */
export function positiveIntParam(request: any, key: string): number | undefined {
  const value = queryParam(request, key)
  if (value === undefined || value === '')
    return undefined
  if (!/^\d{1,15}$/.test(value) || Number(value) < 1)
    throw new HttpError(422, `${key} must be a whole number of at least 1`)
  return Number(value)
}

/**
 * The fields of a JSON body the request must send. A body that is not a JSON object (`null`, an
 * array, a bare string) is a 422, rather than a 500 from the first field read off it.
 */
export async function readJsonObject<T extends object = Record<string, unknown>>(request: Parameters<typeof readJsonBody>[0], maxBytes: number): Promise<T> {
  const body = await readJsonBody(request, maxBytes)
  if (body === null || typeof body !== 'object' || Array.isArray(body))
    throw new HttpError(422, 'The request body must be a JSON object.')
  return body as T
}

/**
 * The fields of a JSON body the request may leave out, as on a DELETE: an absent, unreadable or
 * non-object body has no fields, rather than refusing a request that needs none.
 */
export async function readOptionalJsonBody(request: Parameters<typeof readJsonBody>[0], maxBytes: number): Promise<Record<string, unknown>> {
  const body = await readJsonBody(request, maxBytes).catch(() => null)
  return body !== null && typeof body === 'object' && !Array.isArray(body) ? body as Record<string, unknown> : {}
}
