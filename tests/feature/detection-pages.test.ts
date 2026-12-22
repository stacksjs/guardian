import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { createEnrolmentToken, enrolHost } from '../../app/Guardian/ingest'
import { listDetections, walkDetections } from '../../app/Guardian/operator/detections'
import type { Severity } from '../../app/Guardian/severity'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

const iso = (ms: number) => new Date(ms).toISOString()
/** The form SQLite's CURRENT_TIMESTAMP and the ORM write: no zone, read as UTC. */
const plain = (ms: number) => iso(ms).replace('T', ' ').slice(0, 19)
const T0 = Date.parse('2026-11-02T12:00:00Z')
const HOUR = 3_600_000

let scanSeq = 0
function scanFor(hostId: number): number {
  const key = `pages-scan-${++scanSeq}`
  db.insertInto('scans').values({
    host_id: hostId,
    scan_key: key,
    target: '/srv',
    trigger: 'manual',
    started_at: iso(T0),
    files: 1,
    bytes: 1,
    infected: 1,
    errors: 0,
    uuid: crypto.randomUUID(),
    created_at: iso(T0),
  }).execute()
  return Number((db.selectFrom('scans').select(['id']).where('scan_key', '=', key).first() as { id: number }).id)
}

function detection(scanId: number, signature: string, createdAt: string, extra: { sha256?: string, severity?: Severity } = {}): void {
  db.insertInto('detections').values({
    scan_id: scanId,
    path: `/srv/${signature}`,
    signature,
    source: 'clamav',
    severity: extra.severity ?? 'high',
    action: 'reported',
    sha256: extra.sha256 ?? null,
    uuid: crypto.randomUUID(),
    created_at: createdAt,
  }).execute()
}

describe.skipIf(onPostgres)('detections are listed a page at a time', () => {
  let alpha = 0
  let beta = 0
  let viewer: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    alpha = enrolHost({ token: createEnrolmentToken('pages'), name: 'pages-alpha', platform: 'linux', role: 'server' }).hostId
    beta = enrolHost({ token: createEnrolmentToken('pages'), name: 'pages-beta', platform: 'linux', role: 'server' }).hostId
    const alphaScan = scanFor(alpha)
    const betaScan = scanFor(beta)
    // Oldest first, an hour apart, alternating the two stored timestamp forms.
    detection(alphaScan, 'Win.Trojan_A', iso(T0), { sha256: 'ab12cd34'.repeat(8) })
    detection(alphaScan, 'Win.TrojanXA', plain(T0 + HOUR))
    detection(betaScan, 'Win.Trojan_A', iso(T0 + 2 * HOUR), { severity: 'critical' })
    detection(alphaScan, 'Rate.100%.Sure', plain(T0 + 3 * HOUR))
    detection(betaScan, 'Rate.100X.Sure', iso(T0 + 4 * HOUR))
    detection(alphaScan, 'Win.Trojan_A', plain(T0 + 5 * HOUR))
    detection(betaScan, 'Eicar-Test', iso(T0 + 6 * HOUR))

    viewer = await User.create({ name: 'Pages Viewer', email: 'pages-viewer@example.test', password: 'password-for-pages' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('viewer', guard))
      await createRole('viewer', guard)
    await assignRole(viewer.id, 'viewer', guard)
  }, 60_000)

  it('pages newest first, every detection once, and ends', () => {
    const seen: string[] = []
    let before: number | undefined
    let pages = 0
    for (;;) {
      const page = listDetections({}, { limit: 3, before })
      seen.push(...page.items.map(d => d.createdAt))
      pages++
      if (!page.nextBefore)
        break
      expect(page.items).toHaveLength(3)
      before = page.nextBefore
    }
    expect(pages).toBe(3)
    expect(seen).toHaveLength(7)
    expect(new Set(seen).size).toBe(7)
    const ids = [...walkDetections({}, { pageSize: 2 })].flat().map(d => d.id)
    expect(ids).toEqual([...ids].sort((a, b) => b - a))
    expect(ids).toHaveLength(7)
  })

  it('narrows by signature and hash literally, by host, and by exact time, in the query', () => {
    const signatures = (filter: Parameters<typeof listDetections>[0]) => listDetections(filter).items.map(d => `${d.hostName}:${d.signature}`)
    // LIKE's own wildcards in a filter are the characters they are.
    expect(signatures({ signature: 'trojan_a' })).toEqual(['pages-alpha:Win.Trojan_A', 'pages-beta:Win.Trojan_A', 'pages-alpha:Win.Trojan_A'])
    expect(signatures({ signature: '100%' })).toEqual(['pages-alpha:Rate.100%.Sure'])
    expect(signatures({ sha256: 'AB12CD34AB' })).toEqual(['pages-alpha:Win.Trojan_A'])
    expect(signatures({ hostId: beta })).toEqual(['pages-beta:Eicar-Test', 'pages-beta:Rate.100X.Sure', 'pages-beta:Win.Trojan_A'])
    expect(signatures({ severity: 'critical' })).toEqual(['pages-beta:Win.Trojan_A'])
    // The bounds are exact on both stored forms, though the query selects by day.
    expect(signatures({ since: iso(T0 + HOUR), until: iso(T0 + 3 * HOUR) })).toEqual([
      'pages-alpha:Rate.100%.Sure',
      'pages-beta:Win.Trojan_A',
      'pages-alpha:Win.TrojanXA',
    ])
  })

  it('groups every match by signature, not only the page shown', () => {
    const page = listDetections({ groupBy: 'signature' }, { limit: 1 })
    expect(page.items).toHaveLength(1)
    const trojan = page.grouped!.find(g => g.signature === 'Win.Trojan_A')!
    expect(trojan.count).toBe(3)
    expect(trojan.hosts.sort()).toEqual(['pages-alpha', 'pages-beta'])
    // Stored without a zone, returned as the UTC instant it names.
    expect(trojan.latestAt).toBe(iso(T0 + 5 * HOUR))
  })

  it('serves pages over the API and refuses a page it cannot read', async () => {
    const first = await http.get('/api/operator/detections?limit=4', { actingAs: viewer })
    expect(first.status).toBe(200)
    const body = await first.json() as { items: Array<{ id: number }>, nextBefore: number | null }
    expect(body.items).toHaveLength(4)
    const rest = await http.get(`/api/operator/detections?limit=4&before=${body.nextBefore}`, { actingAs: viewer })
    const restBody = await rest.json() as { items: Array<{ id: number }>, nextBefore: number | null }
    expect(restBody.items).toHaveLength(3)
    expect(restBody.nextBefore).toBeNull()

    for (const bad of ['limit=0', 'limit=ten', 'before=-1', 'hostId=1.5'])
      expect((await http.get(`/api/operator/detections?${bad}`, { actingAs: viewer })).status).toBe(422)
  })

  it('exports every match across pages, not only the first', async () => {
    const scan = scanFor(alpha)
    db.transaction(() => {
      for (let i = 0; i < 1203; i++)
        detection(scan, `Bulk.${i}`, iso(T0 + 7 * HOUR + i * 1000))
    })
    const csv = await (await http.get('/api/operator/detections?format=csv', { actingAs: viewer })).text()
    const lines = csv.trimEnd().split('\n')
    expect(lines[0]).toBe('id,host,severity,signature,source,path,sha256,action,createdAt')
    expect(lines).toHaveLength(1 + 1203 + 7)
    expect(new Set(lines.slice(1).map(line => line.split(',')[0])).size).toBe(1210)

    const sarif = await (await http.get(`/api/operator/detections?format=sarif&hostId=${beta}`, { actingAs: viewer })).json() as { runs: Array<{ results: unknown[] }> }
    expect(sarif.runs[0]!.results).toHaveLength(3)

    // The list itself stops at its page size.
    const listed = listDetections()
    expect(listed.items).toHaveLength(200)
    expect(listed.nextBefore).not.toBeNull()
  })
})
