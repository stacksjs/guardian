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
 * no zone reads them as the UTC instants they are.
 */
export function parseUtcMs(value: string | null | undefined): number {
  if (!value)
    return Number.NaN
  const trimmed = value.trim()
  if (!trimmed)
    return Number.NaN
  if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed))
    return Date.parse(trimmed)
  return Date.parse(`${trimmed.replace(' ', 'T')}Z`)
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
