/**
 * Parse a duration given on the command line: bare milliseconds (`30000`) or a number with a
 * unit (`500ms`, `30s`, `5m`, `1h`). Returns null for anything else, so a typo is an error
 * rather than NaN.
 */
export function parseDurationMs(input: string): number | null {
  const match = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h)?$/i.exec(input.trim())
  if (!match)
    return null
  const value = Number(match[1])
  const unit = (match[2] ?? 'ms').toLowerCase()
  const factor = unit === 'h' ? 3_600_000 : unit === 'm' ? 60_000 : unit === 's' ? 1000 : 1
  const ms = Math.round(value * factor)
  return Number.isFinite(ms) ? ms : null
}
