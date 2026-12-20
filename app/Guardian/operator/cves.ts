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

/** List CVE exposures across the fleet, strictly KEV first, then CVSS desc (P10.09). */
export function listCveExposures(filter: { kevOnly?: boolean, cveId?: string, ecosystem?: string } = {}) {
  const hosts = hostLabels()

  let query = db.selectFrom('cve_exposures').selectAll()
  if (filter.kevOnly)
    query = query.where('kev', '=', true)
  if (filter.cveId)
    query = query.whereRaw(raw`lower(cve_id) = ${filter.cveId.toLowerCase()}`)
  if (filter.ecosystem)
    query = query.where('ecosystem', '=', filter.ecosystem)
  const rows = query.get() as Array<Record<string, unknown>>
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
      || a.cveId.localeCompare(b.cveId),
    )

  return { items: list, virtualPatches: patches }
}
