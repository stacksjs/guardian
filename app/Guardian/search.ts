/**
 * Cross-table fleet search (`GET /api/operator/search?q=...`) for incident triage.
 *
 * Matches a hostname, IP address, CVE ID, SHA-256 prefix, signature, file path, finding check,
 * or WAF site across all Guardian telemetry tables.
 */
import { HttpError } from '@stacksjs/error-handling'
import { raw } from '@stacksjs/query-builder'
import { containsPattern } from './sql-text'
import { flag } from './rows'
import { utcIso } from '../../packages/core/src/time'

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

/**
 * Each group is matched and capped by the database, newest first, so a search reads at most a
 * group's cap of rows from each table rather than every row, and finds an old WAF event or audit
 * entry as readily as a new one. Every match ignores case and takes `%` and `_` literally.
 */
export function searchFleet(rawQuery: string, limitPerGroup = 10): FleetSearchResults {
  const query = String(rawQuery ?? '').trim()
  if (query.length < 2)
    throw new HttpError(422, 'Search query must be at least 2 characters')

  const p = containsPattern(query)
  const cap = Math.max(1, Math.min(50, Math.trunc(limitPerGroup)))

  const hosts = (db.selectFrom('hosts').selectAll()
    .whereRaw(raw`(lower(name) LIKE ${p} ESCAPE '\\' OR lower(node_id) LIKE ${p} ESCAPE '\\' OR lower(CAST(platform AS TEXT)) LIKE ${p} ESCAPE '\\')`)
    .orderBy('id', 'asc')
    .limit(cap)
    .get() as Array<Record<string, unknown>>)
    .map(h => ({
      id: Number(h.id),
      name: String(h.name),
      platform: String(h.platform),
      role: String(h.role),
      enrolmentState: String(h.enrolment_state ?? 'active'),
      href: `/dashboard/hosts?host=${h.id}#host-detail`,
    }))

  const detections = (db.selectFrom('detections').selectAll()
    .whereRaw(raw`(lower(signature) LIKE ${p} ESCAPE '\\' OR lower(path) LIKE ${p} ESCAPE '\\' OR lower(sha256) LIKE ${p} ESCAPE '\\' OR lower(CAST(source AS TEXT)) LIKE ${p} ESCAPE '\\')`)
    .orderBy('id', 'desc')
    .limit(cap)
    .get() as Array<Record<string, unknown>>)
    .map(d => ({
      id: Number(d.id),
      signature: String(d.signature),
      severity: String(d.severity ?? 'high'),
      path: String(d.path),
      sha256: d.sha256 ? String(d.sha256) : null,
      href: `/dashboard/detections?id=${d.id}`,
    }))

  // One result per CVE and package, though many hosts carry it: read matches a page at a time
  // until the cap is met or they run out.
  const seenCves = new Set<string>()
  const cves: FleetSearchResults['cves'] = []
  let afterId = 0
  while (cves.length < cap) {
    const page = db.selectFrom('cve_exposures').selectAll()
      .where('id', '>', afterId)
      .whereRaw(raw`(lower(cve_id) LIKE ${p} ESCAPE '\\' OR lower(package) LIKE ${p} ESCAPE '\\' OR lower(CAST(ecosystem AS TEXT)) LIKE ${p} ESCAPE '\\')`)
      .orderBy('id', 'asc')
      .limit(200)
      .get() as Array<Record<string, unknown>>
    for (const r of page) {
      const dedup = `${r.cve_id}:${r.package}`
      if (cves.length >= cap || seenCves.has(dedup))
        continue
      seenCves.add(dedup)
      cves.push({
        cveId: String(r.cve_id),
        package: String(r.package),
        ecosystem: String(r.ecosystem),
        severity: String(r.severity ?? 'medium'),
        kev: flag(r.kev),
        href: `/dashboard/vulnerabilities?cve=${encodeURIComponent(String(r.cve_id))}`,
      })
    }
    if (page.length < 200)
      break
    afterId = Number(page[page.length - 1]!.id)
  }

  const findings = (db.selectFrom('findings').selectAll()
    .whereRaw(raw`(lower(title) LIKE ${p} ESCAPE '\\' OR lower("check") LIKE ${p} ESCAPE '\\' OR lower(finding_key) LIKE ${p} ESCAPE '\\' OR lower(CAST(category AS TEXT)) LIKE ${p} ESCAPE '\\')`)
    .orderBy('id', 'desc')
    .limit(cap)
    .get() as Array<Record<string, unknown>>)
    .map(f => ({
      id: Number(f.id),
      hostId: Number(f.host_id),
      check: String(f.check),
      title: String(f.title),
      severity: String(f.severity ?? 'medium'),
      href: `/dashboard/hosts?host=${f.host_id}#finding-${f.id}`,
    }))

  const wafEvents = (db.selectFrom('waf_events').selectAll()
    .whereRaw(raw`(lower(site) LIKE ${p} ESCAPE '\\' OR lower(client_ip) LIKE ${p} ESCAPE '\\' OR lower(path) LIKE ${p} ESCAPE '\\' OR CAST(rule_id AS TEXT) LIKE ${p} ESCAPE '\\')`)
    .orderBy('id', 'desc')
    .limit(cap)
    .get() as Array<Record<string, unknown>>)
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

  const auditLogs = (db.selectFrom('audit_logs').selectAll()
    .whereRaw(raw`(lower(actor) LIKE ${p} ESCAPE '\\' OR lower(action) LIKE ${p} ESCAPE '\\' OR lower(target_type) LIKE ${p} ESCAPE '\\' OR lower(reason) LIKE ${p} ESCAPE '\\')`)
    .orderBy('id', 'desc')
    .limit(cap)
    .get() as Array<Record<string, unknown>>)
    .map(a => ({
      id: Number(a.id),
      actor: String(a.actor),
      action: String(a.action),
      targetType: String(a.target_type),
      targetId: String(a.target_id),
      createdAt: utcIso(a.created_at) ?? '',
      href: '/dashboard/settings#audit-log',
    }))

  const totalHits = hosts.length + detections.length + cves.length + findings.length + wafEvents.length + auditLogs.length
  return { query, totalHits, hosts, detections, cves, findings, wafEvents, auditLogs }
}
