import { beforeAll, describe, expect, it } from 'bun:test'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import { buildCorrelatedIncidents } from '../../app/Guardian/correlation'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestCveExposure, ingestFindings, ingestScans, ingestWafEvents } from '../../app/Guardian/ingest'
import { countCveExposures, listCveExposures } from '../../app/Guardian/operator/cves'
import { getHostDetail } from '../../app/Guardian/operator/hosts'
import { searchFleet } from '../../app/Guardian/search'
import { freshDatabase } from '../support/database'
import { clientValue, renderView } from '../support/render'

/** Render a dashboard page as a browser asking for `url` would get it. */
async function renderAt(url: string): Promise<string> {
  installRequestScope()
  enterRequestScope(new Request(`http://guardian.test${url}`))
  const view = new URL(url, 'http://guardian.test').pathname.replace(/^\//, '')
  return renderView(view)
}

/** The rows of the CVE exposure table, by CVE id. */
function listedCves(html: string): string[] {
  const table = html.slice(html.indexOf('<table class="gd-table">'), html.indexOf('</table>'))
  return [...new Set(table.match(/CVE-\d{4}-\d+/g) ?? [])].sort()
}

describe('dashboard deep links', () => {
  let quietHostId = 0
  let detectionId = 0
  let findingId = 0
  let busyHostId = 0
  let busyFindingId = 0

  beforeAll(async () => {
    await freshDatabase()
    const busy = authenticateHost(enrolHost({ token: createEnrolmentToken('links'), name: 'links-busy', platform: 'linux', role: 'server' }).credential)!
    const quiet = authenticateHost(enrolHost({ token: createEnrolmentToken('links'), name: 'links-quiet', platform: 'linux', role: 'server' }).credential)!
    quietHostId = quiet.id as number

    ingestScans(busy, [{ scanKey: 'links-1', target: '/var/www', startedAt: '2026-12-01T10:00:00Z', files: 1, bytes: 10, detections: [{ path: '/var/www/x.php', signature: 'Php.Webshell.Links-1', severity: 'critical', action: 'quarantined' }] }])
    detectionId = Number(Detection.where('signature', 'Php.Webshell.Links-1').first()!.id)

    // A finding on the busy host near its detection, so the two correlate into one incident.
    ingestFindings(busy, [{ findingKey: 'process.tmp_executable:/tmp/x', check: 'process.tmp_executable', category: 'malware', severity: 'critical', title: 'Executable running from /tmp', seenAt: '2026-12-01T10:05:00Z' }])
    busyFindingId = Number(Finding.where('host_id', busy.id).first()!.id)
    busyHostId = busy.id as number
    ingestFindings(quiet, [{ findingKey: 'ssh.root_login', check: 'ssh.root_login', category: 'hardening', severity: 'high', title: 'SSH allows root login' }])
    findingId = Number(Finding.where('host_id', quietHostId).first()!.id)

    ingestCveExposure(busy, {
      inventoryRun: 'links-run',
      exposures: [
        { package: 'openssl', ecosystem: 'dpkg', installedVersion: '3.0.1', cveId: 'CVE-2026-11111', cvss: 9.8, severity: 'critical', kev: true },
        { package: 'libxml2', ecosystem: 'dpkg', installedVersion: '2.9.0', cveId: 'CVE-2026-22222', cvss: 7.5, severity: 'high', kev: false },
      ],
    })

    const event = (site: string, id: string) => ({ eventId: id, occurredAt: new Date().toISOString(), site, ruleId: 941100, anomalyScore: 5, action: 'logged' as const, clientIp: '198.51.100.7', method: 'GET', path: '/', messages: [] })
    ingestWafEvents(busy, [event('shop.example', 'links-w1'), event('blog.example', 'links-w2')])
  }, 60_000)

  it('opens the linked host, with an anchor on each of its findings', async () => {
    const html = await renderAt(`/dashboard/hosts?host=${quietHostId}`)
    // Only the opened host's detail is built.
    expect(html.match(/data-host-id="(\d+)"/g)).toEqual([`data-host-id="${quietHostId}"`])
    expect(html).toContain(`id="finding-${findingId}"`)
    expect(html).toContain(`href="/dashboard/hosts?host=${quietHostId}#finding-${findingId}"`)
    // The host list marks the opened host as the current one, and only that one.
    expect(html.match(/<a href="\/dashboard\/hosts\?host=(\d+)#host-detail"[^>]*aria-current="true"/g)).toEqual([
      expect.stringContaining(`?host=${quietHostId}#host-detail`),
    ])
    expect(html).toContain(`?host=${busyHostId}#host-detail" class="font-medium text-left gd-link" aria-current="false"`)
    // Not a number, or no such host: the page opens its usual default instead.
    expect(await renderAt('/dashboard/hosts?host=abc')).not.toContain(`data-host-id="${quietHostId}"`)
  }, 60_000)

  it('narrows the vulnerabilities page to a CVE or to KEV', async () => {
    expect(listedCves(await renderAt('/dashboard/vulnerabilities'))).toEqual(['CVE-2026-11111', 'CVE-2026-22222'])
    const one = await renderAt('/dashboard/vulnerabilities?cve=CVE-2026-22222')
    expect(listedCves(one)).toEqual(['CVE-2026-22222'])
    expect(one).toContain('Show every exposure')
    expect(listedCves(await renderAt('/dashboard/vulnerabilities?kev=true'))).toEqual(['CVE-2026-11111'])
    expect(await renderAt('/dashboard/vulnerabilities?cve=CVE-1999-0001')).toContain('Nothing matches this filter')
    // A CVE id matches whatever its case; the ecosystem filter is exact.
    expect(listCveExposures({ cveId: 'cve-2026-22222' }).items.map(c => c.cveId)).toEqual(['CVE-2026-22222'])
    expect(listCveExposures({ ecosystem: 'dpkg', kevOnly: true }).items.map(c => c.cveId)).toEqual(['CVE-2026-11111'])
    expect(listCveExposures({ ecosystem: 'npm' }).items).toEqual([])
    // Paged, the list is the same exposures in the same order, a page at a time.
    const whole = listCveExposures().items
    const paged = [listCveExposures({}, { limit: 1 }), listCveExposures({}, { limit: 1, offset: 1 })]
    expect(paged.flatMap(p => p.items)).toEqual(whole)
    expect(paged.map(p => p.nextOffset)).toEqual([1, null])
    expect(countCveExposures()).toBe(whole.length)
  }, 60_000)

  it('opens the linked detection, and says so when it is gone', async () => {
    const opened = clientValue(await renderAt(`/dashboard/detections?id=${detectionId}`), 'openedDetection') as { detection: { id: number } }
    expect(opened.detection.id).toBe(detectionId)
    const gone = await renderAt('/dashboard/detections?id=987654')
    expect(clientValue(gone, 'openedDetection')).toBeNull()
    expect(clientValue(gone, 'missingDetectionId')).toBe(987654)
  }, 60_000)

  it('narrows the WAF page to the linked site, without creating one', async () => {
    const shop = await renderAt('/dashboard/waf?site=shop.example')
    expect((clientValue(shop, 'wafTargets') as Array<{ site: string }>).map(t => t.site)).toEqual(['shop.example'])
    const graduations = db.selectFrom('waf_graduations').selectAll().get().length
    const unknown = await renderAt('/dashboard/waf?site=nowhere.example')
    expect(unknown).toContain('No site named nowhere.example')
    expect(db.selectFrom('waf_graduations').selectAll().get().length).toBe(graduations)
    expect((clientValue(await renderAt('/dashboard/waf'), 'wafTargets') as unknown[]).length).toBe(2)
  }, 60_000)

  it('links each record to the page that shows it', () => {
    const detail = getHostDetail(quietHostId)!
    expect(detail.risk.penalties.map(p => p.href)).toContain(`/dashboard/hosts?host=${quietHostId}#finding-${findingId}`)
    const hrefs = buildCorrelatedIncidents().flatMap(i => i.timeline.map(t => t.href))
    expect(hrefs).toContain(`/dashboard/hosts?host=${busyHostId}#finding-${busyFindingId}`)
    expect(hrefs).toContain(`/dashboard/detections?id=${detectionId}`)

    expect(searchFleet('Links-1').detections[0]!.href).toBe(`/dashboard/detections?id=${detectionId}`)
    expect(searchFleet('CVE-2026-22222').cves[0]!.href).toBe('/dashboard/vulnerabilities?cve=CVE-2026-22222')
    expect(searchFleet('shop.example').wafEvents[0]!.href).toBe('/dashboard/waf?site=shop.example')
    expect(searchFleet('root login').findings[0]!.href).toBe(`/dashboard/hosts?host=${quietHostId}#finding-${findingId}`)
  })
})
