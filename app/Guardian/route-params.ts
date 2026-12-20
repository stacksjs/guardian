import { HttpError } from '@stacksjs/error-handling'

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
