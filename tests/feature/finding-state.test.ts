import { beforeAll, describe, expect, it } from 'bun:test'
import process from 'node:process'
import { generateCompliancePostureReport } from '../../app/Guardian/compliance-report'
import { buildCorrelatedIncidents } from '../../app/Guardian/correlation'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestFindings, resolveHostPolicy } from '../../app/Guardian/ingest'
import { getHostDetail, listHosts } from '../../app/Guardian/operator/hosts'
import { getOverviewData } from '../../app/Guardian/operator/overview'
import { computeHostRiskScore, isSuppressionActive } from '../../app/Guardian/risk-score'
import { freshDatabase } from '../support/database'

/** A UTC instant as SQLite and the ORM store it: no zone, so it must never be read as local time. */
function storedUtc(ms: number): string {
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19)
}

beforeAll(async () => {
  await freshDatabase()
})

describe('which findings are open', () => {
  it('agrees across the score, overview, host list, host detail, correlation, compliance and host policy', () => {
    const enrolled = enrolHost({ token: createEnrolmentToken('finding-state', 1), name: 'finding-state', platform: 'linux', role: 'server' })
    const host = authenticateHost(enrolled.credential)!
    const nowMs = Date.now()
    const critical = (key: string) => ({ findingKey: key, check: `check.${key}`, category: 'malware', severity: 'critical', title: `finding ${key}` })
    ingestFindings(host, [critical('open'), critical('resolved'), critical('suppressed'), critical('lapsed')])

    // One stopped being reported, one is suppressed for another day, and one's suppression ran
    // out an hour ago (stored as the zone-less UTC text the database keeps).
    ingestFindings(host, [critical('open'), critical('suppressed'), critical('lapsed')], { completedChecks: ['check.resolved'] })
    const suppress = (key: string, expiresMs: number) => db.updateTable('findings')
      .set({ suppressed: true, suppression_reason: 'accepted', suppression_expires_at: storedUtc(expiresMs) })
      .where('host_id', '=', enrolled.hostId)
      .where('finding_key', '=', key)
      .execute()
    suppress('suppressed', nowMs + 86_400_000)
    suppress('lapsed', nowMs - 3_600_000)

    const open = ['open', 'lapsed']
    expect(computeHostRiskScore(enrolled.hostId, nowMs)!.counts.findingsBySeverity.critical).toBe(open.length)
    expect(listHosts(nowMs).find(h => h.id === enrolled.hostId)!.findingsBySeverity.critical).toBe(open.length)
    expect(getOverviewData(nowMs).criticalFindings).toBe(open.length)
    expect(generateCompliancePostureReport(nowMs).findings.openCritical).toBe(open.length)

    const detail = getHostDetail(enrolled.hostId, nowMs)!
    const shown = Object.fromEntries(Object.values(detail.findingsByCategory).flat().map(f => [f.findingKey, { suppressed: f.suppressed, resolved: f.resolvedAt !== null }]))
    expect(shown).toEqual({
      open: { suppressed: false, resolved: false },
      resolved: { suppressed: false, resolved: true },
      suppressed: { suppressed: true, resolved: false },
      lapsed: { suppressed: false, resolved: false },
    })

    const correlated = buildCorrelatedIncidents().flatMap(i => i.timeline).filter(e => e.engine === 'host').map(e => e.title)
    expect(correlated.sort()).toEqual(['Host finding (malware): finding lapsed', 'Host finding (malware): finding open'])

    expect(resolveHostPolicy(host).suppressions.map(s => s.findingKey)).toEqual(['suppressed'])
  })

  it('reads a stored expiry as UTC whatever the server\'s time zone', () => {
    // bun test runs in UTC, where reading the text as local time would go unnoticed.
    const zone = process.env.TZ
    process.env.TZ = 'America/Los_Angeles'
    try {
      const row = { suppressed: true, suppression_expires_at: '2026-12-06 10:00:00' }
      expect(isSuppressionActive(row, Date.parse('2026-12-06T09:59:00Z'))).toBe(true)
      expect(isSuppressionActive(row, Date.parse('2026-12-06T10:01:00Z'))).toBe(false)
    }
    finally {
      process.env.TZ = zone
    }
  })
})
