/**
 * The badge a severity is drawn with, on every dashboard page and in both the server-rendered and
 * the client-rendered tables, so `high` never looks like `medium` on one page and `critical` on
 * another. The scale is Guardian's one severity scale (app/Guardian/severity.ts); anything else is
 * drawn neutral rather than guessed at.
 */
const BADGES: Record<string, string> = {
  critical: 'gd-badge-critical',
  high: 'gd-badge-high',
  medium: 'gd-badge-medium',
  low: 'gd-badge-low',
  info: 'gd-badge-info',
}

export function severityBadgeClass(severity: unknown): string {
  return typeof severity === 'string' ? (BADGES[severity.toLowerCase()] ?? 'gd-badge-neutral') : 'gd-badge-neutral'
}
