/**
 * The sidebar's quick search: each hit the fleet search returns, as one line that links to where
 * it is shown, in the order the groups are listed. The search already gives every hit its page;
 * this only names it.
 */
export interface QuickSearchHit {
  /** The group, as the line's prefix: Host, Detection, CVE, Finding, WAF or Audit. */
  kind: string
  text: string
  href: string
}

type Row = Record<string, unknown>

const GROUPS: Array<{ key: string, kind: string, text: (row: Row) => string }> = [
  { key: 'hosts', kind: 'Host', text: r => String(r.name) },
  { key: 'detections', kind: 'Detection', text: r => `${r.signature} at ${r.path}` },
  { key: 'cves', kind: 'CVE', text: r => `${r.cveId} in ${r.package}` },
  { key: 'findings', kind: 'Finding', text: r => String(r.title) },
  { key: 'wafEvents', kind: 'WAF', text: r => `${r.method} ${r.path} on ${r.site}` },
  { key: 'auditLogs', kind: 'Audit', text: r => `${r.action} by ${r.actor}` },
]

export function quickSearchHits(results: Record<string, unknown> | null): QuickSearchHit[] {
  if (!results)
    return []
  return GROUPS.flatMap(({ key, kind, text }) => {
    const rows = results[key]
    return Array.isArray(rows)
      ? rows.filter((row): row is Row => Boolean(row) && typeof (row as Row).href === 'string').map(row => ({ kind, text: text(row), href: String(row.href) }))
      : []
  })
}
