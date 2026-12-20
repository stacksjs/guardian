/**
 * How the dashboard writes the times and sizes it shows: the same on the server, which renders the
 * page, and in the browser, which renders what a page loads later, so one value never reads two ways.
 *
 * Every time Guardian stores is UTC, in one of three spellings: an ISO instant with its zone
 * (`2026-12-20T16:22:14.313Z`), the same without the zone (the ORM drops it from a timestamp column),
 * or SQLite's `2026-12-20 16:22:14`. A time with no zone is therefore read as UTC, and shown as UTC,
 * since the server that renders a page cannot know the reader's zone.
 */

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const ZONED = /(?:Z|[+-]\d{2}:?\d{2})$/i
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/

/** The instant a stored time names, or null when it names none. A time with no zone is UTC. */
export function parseInstant(value: unknown): Date | null {
  if (value instanceof Date)
    return Number.isNaN(value.getTime()) ? null : value
  if (typeof value !== 'string')
    return null
  const text = value.trim()
  if (!text)
    return null
  const iso = DATE_ONLY.test(text)
    ? `${text}T00:00:00Z`
    : ZONED.test(text) ? text.replace(' ', 'T') : `${text.replace(' ', 'T')}Z`
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? null : date
}

function pad(n: number): string {
  return String(n).padStart(2, '0')
}

/** A day as `20 Dec 2026`, read in UTC. */
export function formatDate(value: unknown, empty: string = ''): string {
  const date = parseInstant(value)
  if (!date)
    return typeof value === 'string' && value.trim() ? value : empty
  return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}`
}

/** A time as `20 Dec 2026, 16:22 UTC`. A value that is not a time is shown as it is, and none as `empty`. */
export function formatDateTime(value: unknown, empty: string = ''): string {
  const date = parseInstant(value)
  if (!date)
    return typeof value === 'string' && value.trim() ? value : empty
  return `${formatDate(date)}, ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())} UTC`
}

/** The exact instant, for a `<time datetime>` or a tooltip: always an ISO instant in UTC. */
export function isoInstant(value: unknown): string {
  return parseInstant(value)?.toISOString() ?? ''
}

/** A size in bytes as `512 B`, `1.5 KB`, `12 MB` or `2.1 GB`, in binary units. */
export function formatBytes(bytes: unknown, unknown: string = 'unknown size'): string {
  const n = typeof bytes === 'string' && bytes.trim() !== '' ? Number(bytes) : bytes
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0)
    return unknown
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let size = n
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit++
  }
  if (unit === 0)
    return `${size} B`
  const rounded = Math.round(size * 10) / 10
  return `${Number.isInteger(rounded) ? rounded : rounded.toFixed(1)} ${units[unit]}`
}
