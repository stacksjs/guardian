/**
 * Reading Guardian's own columns back out of a database row.
 *
 * A boolean column comes back as 0 or 1 from SQLite and MySQL, and as true or false from Postgres.
 *
 * A JSON column comes back as text from SQLite and MySQL, and already parsed from Postgres's json
 * types, so every reader takes either. None of them throws: a value that does not parse reads as
 * the fallback, which is what every caller wanted from its own copy of this code.
 */

/** A JSON column, or `fallback` when it is empty or does not parse. */
export function jsonColumn<T>(raw: unknown, fallback: T): T {
  if (raw === null || raw === undefined || raw === '')
    return fallback
  if (typeof raw === 'object')
    return raw as T
  try {
    return JSON.parse(String(raw)) as T
  }
  catch {
    return fallback
  }
}

/** A JSON column that holds an object, or null when it is empty, does not parse, or is not one. */
export function jsonObject(raw: unknown): Record<string, unknown> | null {
  const value = jsonColumn<unknown>(raw, null)
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null
}

/** A JSON column that holds an array, or an empty array when it is empty, does not parse, or is not one. */
export function jsonArray(raw: unknown): unknown[] {
  const value = jsonColumn<unknown>(raw, [])
  return Array.isArray(value) ? value : []
}

/** A boolean column, from any driver. */
export function flag(raw: unknown): boolean {
  return raw === true || raw === 1
}
