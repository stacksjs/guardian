import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { createEnrolmentToken, enrolHost } from '../../app/Guardian/ingest'
import { listHosts } from '../../app/Guardian/operator/hosts'
import { getOverviewData } from '../../app/Guardian/operator/overview'
import { computeHostRiskScore } from '../../app/Guardian/risk-score'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

const NOW = Date.parse('2026-12-10T06:00:00Z')
const HOUR = 3_600_000
const DAY = 24 * HOUR
const iso = (ms: number) => new Date(ms).toISOString()
/** The form SQLite's CURRENT_TIMESTAMP and the ORM write: no zone, read as UTC. */
const plain = (ms: number) => iso(ms).replace('T', ' ').slice(0, 19)

function scanFor(hostId: number, key: string): number {
  db.insertInto('scans').values({
    host_id: hostId,
    scan_key: key,
    target: '/srv',
    trigger: 'manual',
    started_at: iso(NOW - DAY),
    finished_at: iso(NOW - DAY),
    files: 1,
    bytes: 1,
    infected: 1,
    errors: 0,
    uuid: crypto.randomUUID(),
    created_at: iso(NOW - DAY),
  }).execute()
  return Number((db.selectFrom('scans').select(['id']).where('scan_key', '=', key).first() as { id: number }).id)
}

function detection(scanId: number, signature: string, createdAt: string): void {
  db.insertInto('detections').values({
    scan_id: scanId,
    path: `/srv/${signature}`,
    signature,
    source: 'clamav',
    severity: 'low',
    action: 'reported',
    uuid: crypto.randomUUID(),
    created_at: createdAt,
  }).execute()
}

function wafEvent(hostId: number, id: string, occurredAt: number, anomalyScore: number, action: 'blocked' | 'logged'): void {
  db.insertInto('waf_events').values({
    host_id: hostId,
    event_id: id,
    occurred_at: iso(occurredAt),
    site: 'windows.example',
    rule_id: 942100,
    anomaly_score: anomalyScore,
    action,
    client_ip: '198.51.100.30',
    method: 'GET',
    path: '/',
    messages: '[]',
    uuid: crypto.randomUUID(),
    created_at: iso(occurredAt),
  }).execute()
}

describe.skipIf(onPostgres)('the score reads its windows exactly', () => {
  let alpha = 0
  let beta = 0

  beforeAll(async () => {
    await freshDatabase()
    alpha = enrolHost({ token: createEnrolmentToken('windows'), name: 'windows-alpha', platform: 'linux', role: 'server' }).hostId
    beta = enrolHost({ token: createEnrolmentToken('windows'), name: 'windows-beta', platform: 'linux', role: 'server' }).hostId
    db.updateTable('hosts').set({ last_seen_at: iso(NOW) }).execute()

    const alphaScan = scanFor(alpha, 'windows-alpha-scan')
    const betaScan = scanFor(beta, 'windows-beta-scan')
    // Just inside and just outside the 7-day window, in both stored forms. The outside ones fall
    // on the cutoff's own UTC day, which the database prefilter keeps and the exact check drops.
    detection(alphaScan, 'Inside.Iso', iso(NOW - 7 * DAY + HOUR))
    detection(alphaScan, 'Inside.Plain', plain(NOW - 7 * DAY + HOUR))
    detection(alphaScan, 'Outside.Iso', iso(NOW - 7 * DAY - HOUR))
    detection(alphaScan, 'Outside.Plain', plain(NOW - 7 * DAY - HOUR))
    detection(alphaScan, 'Long.Gone', plain(NOW - 300 * DAY))
    // Beta's detection is beta's, reached through its scan.
    detection(betaScan, 'Beta.Only', plain(NOW - 2 * DAY))

    wafEvent(alpha, 'in-window', NOW - 23 * HOUR, 8, 'logged')
    wafEvent(alpha, 'out-of-window', NOW - 25 * HOUR, 8, 'logged')
    wafEvent(alpha, 'below-threshold', NOW - HOUR, 4, 'blocked')
    wafEvent(beta, 'beta-blocked', NOW - 2 * HOUR, 12, 'blocked')
  }, 60_000)

  it('counts only what falls inside each window, for the host it belongs to', () => {
    const a = computeHostRiskScore(alpha, NOW)!
    expect(a.counts.recentDetections).toBe(2)
    expect(a.penalties.filter(p => p.source === 'detection').map(p => p.label).sort()).toEqual([
      'Detection: Inside.Iso (/srv/Inside.Iso)',
      'Detection: Inside.Plain (/srv/Inside.Plain)',
    ])
    expect(a.counts.recentWafAnomalies).toBe(1)

    const b = computeHostRiskScore(beta, NOW)!
    expect(b.counts.recentDetections).toBe(1)
    expect(b.counts.recentWafAnomalies).toBe(1)
  })

  it('scores a host the same alone, in the host list and in the overview', () => {
    const listed = listHosts(NOW)
    for (const id of [alpha, beta])
      expect(listed.find(h => h.id === id)!.score).toBe(computeHostRiskScore(id, NOW)!.score)
    const overview = getOverviewData(NOW)
    expect(overview.fleetScore).toBe(Math.round(listed.reduce((sum, h) => sum + h.score, 0) / listed.length))
  })

  it('counts the overview trend by UTC day, in both stored forms', () => {
    const overview = getOverviewData(NOW)
    const byDay = Object.fromEntries(overview.trend.map(t => [t.day, t]))
    // NOW is 06:00 UTC, so NOW - 7d + 1h falls on the day seven days back, outside the trend.
    expect(byDay['2026-12-08']!.detections).toBe(1)
    // Both logged events, 25 and 23 hours back, fall on the 9th: the trend is by day, not window.
    expect(byDay['2026-12-09']!).toMatchObject({ wafLogged: 2, wafBlocked: 0 })
    expect(byDay['2026-12-10']!).toMatchObject({ wafBlocked: 2, wafLogged: 0 })
    expect(overview.wafBlocked24h).toBe(2)
    expect(overview.wafAnomalies24h).toBe(2)
    expect(overview.openDetections).toBe(6)
  })
})
