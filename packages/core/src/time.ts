/**
 * Reading timestamps as UTC instants.
 *
 * JavaScript's `Date.parse` reads an ISO date and time with no zone in the local time zone of
 * whatever machine runs it, so the same stored or written value names a different instant on a
 * server in another zone. Everything here reads a missing zone as UTC.
 */

/**
 * Parse a stored timestamp as UTC milliseconds, or NaN.
 *
 * Stacks ORM and SQLite `CURRENT_TIMESTAMP` store UTC instants without a trailing `Z` (for
 * example `2026-12-06T14:14:36.957` or `2026-12-06 14:14:36`); appending `Z` when the value names
 * no zone reads them as the UTC instants they are. Postgres hands a `timestamp` column back as a
 * `Date`, already the instant it names, so a `Date` is taken as it is.
 */
export function parseUtcMs(value: unknown): number {
  if (value instanceof Date)
    return value.getTime()
  if (typeof value !== 'string')
    return Number.NaN
  const trimmed = value.trim()
  if (!trimmed)
    return Number.NaN
  if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed))
    return Date.parse(trimmed)
  return Date.parse(`${trimmed.replace(' ', 'T')}Z`)
}

/**
 * A stored timestamp as Guardian hands it out: an ISO 8601 instant in UTC with its `Z`
 * (`2026-12-06T14:14:36.957Z`), or null when there is none.
 *
 * The same column comes back as `2026-12-06 14:14:36` from SQLite and as a `Date` from Postgres,
 * and `String()` of a `Date` is the local-time text of whichever machine runs it. Writing every
 * one in this form means a reader sees the same instant, spelled one way, whatever the database.
 * A string that names no instant is returned as it is, rather than lost; anything else is null.
 */
export function utcIso(value: unknown): string | null {
  const ms = parseUtcMs(value)
  if (Number.isNaN(ms))
    return typeof value === 'string' && value.trim() ? value : null
  return new Date(ms).toISOString()
}

const ISO_TIMESTAMP = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)?(?:Z|[+-]\d{2}:?\d{2})?$/i

/**
 * Parse a date, or a date and time, that a person or a client wrote, as UTC milliseconds; NaN for
 * anything that is not ISO 8601. A value with no zone is UTC, as stored values are, so it names
 * the same instant whichever machine reads it. Looser forms that `Date.parse` takes, such as
 * `Dec 25 2026` or `1` (read as the year 2001), are refused.
 */
export function parseTimestampInput(value: unknown): number {
  if (typeof value !== 'string' || !ISO_TIMESTAMP.test(value.trim()))
    return Number.NaN
  return parseUtcMs(value)
}
