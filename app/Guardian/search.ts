/**
 * Cross-table fleet search (`GET /api/operator/search?q=...`) for incident triage.
 *
 * Matches a hostname, IP address, CVE ID, SHA-256 prefix, signature, file path, finding check,
 * or WAF site across all Guardian telemetry tables in a single query.
 */
import { HttpError } from '@stacksjs/error-handling'

export interface FleetSearchResults {
  query: string
  totalHits: number
  hosts: Array<{ id: number, name: string, platform: string, role: string, enrolmentState: string, href: string }>
  detections: Array<{ id: number, signature: string, severity: string, path: string, sha256: string | null, href: string }>
  cves: Array<{ cveId: string, package: string, ecosystem: string, severity: string, kev: boolean, href: string }>
  findings: Array<{ id: number, hostId: number, check: string, title: string, severity: string, href: string }>
  wafEvents: Array<{ id: number, site: string, clientIp: string | null, method: string, path: string, action: string, ruleId: number | null, href: string }>
  auditLogs: Array<{ id: number, actor: string, action: string, targetType: string, targetId: string, createdAt: string, href: string }>
}

function includesCi(value: unknown, needle: string): boolean {
  if (value === null || value === undefined)
    return false
  return String(value).toLowerCase().includes(needle)
}

export function searchFleet(rawQuery: string, limitPerGroup = 10): FleetSearchResults {
  const query = String(rawQuery ?? '').trim()
  if (query.length < 2)
    throw new HttpError(422, 'Search query must be at least 2 characters')

  const needle = query.toLowerCase()
  const cap = Math.max(1, Math.min(50, Math.trunc(limitPerGroup)))

  const hosts = (db.selectFrom('hosts').selectAll().get() as Array<Record<string, unknown>>)
    .filter(h => includesCi(h.name, needle) || includesCi(h.node_id, needle) || includesCi(h.platform, needle))
    .slice(0, cap)
    .map(h => ({
      id: Number(h.id),
      name: String(h.name),
      platform: String(h.platform),
      role: String(h.role),
      enrolmentState: String(h.enrolment_state ?? 'active'),
      href: `/dashboard/hosts?host=${h.id}`,
    }))

  const detections = (db.selectFrom('detections').selectAll().orderBy('id', 'desc').get() as Array<Record<string, unknown>>)
    .filter(d => includesCi(d.signature, needle) || includesCi(d.path, needle) || includesCi(d.sha256, needle) || includesCi(d.source, needle))
    .slice(0, cap)
    .map(d => ({
      id: Number(d.id),
      signature: String(d.signature),
      severity: String(d.severity ?? 'high'),
      path: String(d.path),
      sha256: d.sha256 ? String(d.sha256) : null,
      href: `/dashboard/detections?id=${d.id}`,
    }))

  const seenCves = new Set<string>()
  const cves: FleetSearchResults['cves'] = []
  for (const r of db.selectFrom('cve_exposures').selectAll().get() as Array<Record<string, unknown>>) {
    if (cves.length >= cap)
      break
    if (!(includesCi(r.cve_id, needle) || includesCi(r.package, needle) || includesCi(r.ecosystem, needle)))
      continue
    const dedup = `${r.cve_id}:${r.package}`
    if (seenCves.has(dedup))
      continue
    seenCves.add(dedup)
    cves.push({
      cveId: String(r.cve_id),
      package: String(r.package),
      ecosystem: String(r.ecosystem),
      severity: String(r.severity ?? 'medium'),
      kev: r.kev === true || r.kev === 1,
      href: `/dashboard/vulnerabilities?cve=${encodeURIComponent(String(r.cve_id))}`,
    })
  }

  const findings = (db.selectFrom('findings').selectAll().orderBy('id', 'desc').get() as Array<Record<string, unknown>>)
    .filter(f => includesCi(f.title, needle) || includesCi(f.check, needle) || includesCi(f.finding_key, needle) || includesCi(f.category, needle))
    .slice(0, cap)
    .map(f => ({
      id: Number(f.id),
      hostId: Number(f.host_id),
      check: String(f.check),
      title: String(f.title),
      severity: String(f.severity ?? 'medium'),
      href: `/dashboard/hosts?host=${f.host_id}#finding-${f.id}`,
    }))

  const wafEvents = (db.selectFrom('waf_events').selectAll().orderBy('id', 'desc').limit(1000).get() as Array<Record<string, unknown>>)
    .filter(w => includesCi(w.site, needle) || includesCi(w.client_ip, needle) || includesCi(w.path, needle) || includesCi(w.rule_id, needle))
    .slice(0, cap)
    .map(w => ({
      id: Number(w.id),
      site: String(w.site),
      clientIp: w.client_ip ? String(w.client_ip) : null,
      method: String(w.method ?? 'GET'),
      path: String(w.path ?? '/'),
      action: String(w.action ?? 'logged'),
      ruleId: w.rule_id === null || w.rule_id === undefined ? null : Number(w.rule_id),
      href: `/dashboard/waf?site=${encodeURIComponent(String(w.site))}`,
    }))

  const auditLogs = (db.selectFrom('audit_logs').selectAll().orderBy('id', 'desc').limit(500).get() as Array<Record<string, unknown>>)
    .filter(a => includesCi(a.actor, needle) || includesCi(a.action, needle) || includesCi(a.target_type, needle) || includesCi(a.reason, needle))
    .slice(0, cap)
    .map(a => ({
      id: Number(a.id),
      actor: String(a.actor),
      action: String(a.action),
      targetType: String(a.target_type),
      targetId: String(a.target_id),
      createdAt: String(a.created_at ?? ''),
      href: '/dashboard/settings',
    }))

  const totalHits = hosts.length + detections.length + cves.length + findings.length + wafEvents.length + auditLogs.length
  return { query, totalHits, hosts, detections, cves, findings, wafEvents, auditLogs }
}
