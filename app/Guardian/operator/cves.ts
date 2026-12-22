/**
 * CVE exposures across the fleet, KEV first.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. It only reads.
 */
import { raw } from '@stacksjs/query-builder'
import { hostLabels, hostName } from '../host-labels'
import { flag } from '../rows'
import { type Severity, severityRank } from '../severity'
import { listVirtualPatches } from '../virtual-patch'

export interface CveFilter {
  kevOnly?: boolean
  cveId?: string
  ecosystem?: string
}

/** Exposures on one page of the list: a CVE in one package, however many hosts have it. */
export const CVE_PAGE = { default: 200, max: 1000 } as const

const RANKED = raw`cve_id, package, ecosystem, MAX(CASE WHEN kev THEN 1 ELSE 0 END) AS kev_rank, MAX(COALESCE(cvss, -1)) AS cvss_rank, MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AS severity_rank`

function exposuresMatching(filter: CveFilter) {
  let query = db.selectFrom('cve_exposures')
  if (filter.kevOnly)
    query = query.where('kev', '=', true)
  if (filter.cveId)
    query = query.whereRaw(raw`lower(cve_id) = ${filter.cveId.toLowerCase()}`)
  if (filter.ecosystem)
    query = query.where('ecosystem', '=', filter.ecosystem)
  return query
}

/** The rows behind one page of exposures: the database ranks and cuts the page, then reads only its rows. */
function exposureRows(filter: CveFilter, page: { limit: number, offset: number }): { rows: Array<Record<string, unknown>>, more: boolean } {
  const keys = exposuresMatching(filter)
    .select(RANKED)
    .groupBy('cve_id', 'package', 'ecosystem')
    .orderBy('kev_rank', 'desc')
    .orderBy('cvss_rank', 'desc')
    .orderBy('severity_rank', 'desc')
    .orderBy('cve_id', 'asc')
    .orderBy('package', 'asc')
    .orderBy('ecosystem', 'asc')
    .limit(page.limit + 1)
    .offset(page.offset)
    .get() as Array<{ cve_id: unknown, package: unknown, ecosystem: unknown }>
  const more = keys.length > page.limit
  const wanted = new Set(keys.slice(0, page.limit).map(exposureKey))
  const cveIds = [...new Set(keys.slice(0, page.limit).map(k => String(k.cve_id)))]
  const rows: Array<Record<string, unknown>> = []
  for (let i = 0; i < cveIds.length; i += 500)
    rows.push(...exposuresMatching(filter).selectAll().where('cve_id', 'in', cveIds.slice(i, i + 500)).get() as Array<Record<string, unknown>>)
  return { rows: rows.filter(r => wanted.has(exposureKey(r))), more }
}

function exposureKey(row: { cve_id?: unknown, package?: unknown, ecosystem?: unknown }): string {
  return JSON.stringify([row.cve_id, row.package, row.ecosystem])
}

/** How many exposures the filter matches, counted as the list counts them. */
export function countCveExposures(filter: CveFilter = {}): number {
  return (exposuresMatching(filter).select(raw`cve_id, package, ecosystem`).groupBy('cve_id', 'package', 'ecosystem').get() as unknown[]).length
}

/**
 * CVE exposures across the fleet, strictly KEV first, then CVSS desc (P10.09). Given a page, only
 * that page of them, with `nextOffset` where the next one starts (null at the end of the list).
 */
export function listCveExposures(filter: CveFilter = {}, page?: { limit?: number, offset?: number }) {
  const hosts = hostLabels()
  const limit = Math.min(Math.max(page?.limit ?? CVE_PAGE.default, 1), CVE_PAGE.max)
  const offset = Math.max(page?.offset ?? 0, 0)
  const { rows, more } = page
    ? exposureRows(filter, { limit, offset })
    : { rows: exposuresMatching(filter).selectAll().get() as Array<Record<string, unknown>>, more: false }
  const patches = listVirtualPatches()
  const patchesByCve = new Map<string, typeof patches>()
  for (const patch of patches)
    patchesByCve.set(patch.cveId, [...patchesByCve.get(patch.cveId) ?? [], patch])

  const grouped = new Map<string, {
    cveId: string
    package: string
    ecosystem: string
    installedVersions: Set<string>
    fixedVersion: string | null
    cvss: number | null
    severity: Severity
    kev: boolean
    kevDueDate: string | null
    hosts: Array<{ hostId: number, hostName: string, installedVersion: string }>
  }>()

  for (const r of rows) {
    const kev = flag(r.kev)
    const cveId = String(r.cve_id)
    const pkg = String(r.package)
    const ecosystem = String(r.ecosystem)

    const key = `${cveId}::${pkg}::${ecosystem}`
    const hostId = Number(r.host_id)
    const installedVersion = String(r.installed_version)
    const entry = grouped.get(key)
    if (entry) {
      entry.installedVersions.add(installedVersion)
      entry.hosts.push({ hostId, hostName: hostName(hosts, hostId), installedVersion })
      if (kev)
        entry.kev = true
      // Hosts scored from different advisory versions can disagree; the worst one stands.
      entry.cvss = Math.max(entry.cvss ?? -1, Number(r.cvss ?? -1))
      if (entry.cvss < 0)
        entry.cvss = null
      if (severityRank(String(r.severity ?? 'medium') as Severity) > severityRank(entry.severity))
        entry.severity = String(r.severity) as Severity
      if (r.kev_due_date && !entry.kevDueDate)
        entry.kevDueDate = String(r.kev_due_date)
    }
    else {
      grouped.set(key, {
        cveId,
        package: pkg,
        ecosystem,
        installedVersions: new Set([installedVersion]),
        fixedVersion: r.fixed_version ? String(r.fixed_version) : null,
        cvss: r.cvss === null || r.cvss === undefined ? null : Number(r.cvss),
        severity: String(r.severity ?? 'medium') as Severity,
        kev,
        kevDueDate: r.kev_due_date ? String(r.kev_due_date) : null,
        hosts: [{ hostId, hostName: hostName(hosts, hostId), installedVersion }],
      })
    }
  }

  const list = [...grouped.values()]
    .map(g => ({
      cveId: g.cveId,
      package: g.package,
      ecosystem: g.ecosystem,
      installedVersions: [...g.installedVersions],
      fixedVersion: g.fixedVersion,
      cvss: g.cvss,
      severity: g.severity,
      kev: g.kev,
      kevDueDate: g.kevDueDate,
      hostsAffected: g.hosts.length,
      hosts: g.hosts,
      virtualPatches: patchesByCve.get(g.cveId) ?? [],
    }))
    .sort((a, b) =>
      (Number(b.kev) - Number(a.kev))
      || ((b.cvss ?? -1) - (a.cvss ?? -1))
      || (severityRank(b.severity) - severityRank(a.severity))
      || compareText(a.cveId, b.cveId)
      || compareText(a.package, b.package)
      || compareText(a.ecosystem, b.ecosystem),
    )

  return { items: list, virtualPatches: patches, nextOffset: more ? offset + limit : null }
}

/** Text order by code point, the same whatever the server's locale. */
function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}
