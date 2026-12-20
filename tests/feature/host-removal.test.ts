import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestScans, revokeHost } from '../../app/Guardian/ingest'
import { removeHost } from '../../app/Guardian/operator-api'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

function scanWithDetections(host: NonNullable<ReturnType<typeof authenticateHost>>, key: string, count: number): void {
  ingestScans(host, [{
    scanKey: key,
    target: '/srv',
    trigger: 'manual',
    startedAt: new Date().toISOString(),
    files: count,
    bytes: count,
    detections: Array.from({ length: count }, (_, i) => ({
      path: `/srv/${key}/${i}`,
      signature: `Removal.${key}`,
      source: 'clamav',
      severity: 'high',
      action: 'quarantined',
      quarantine: { storedAt: `/var/lib/guardian/quarantine/${key}-${i}.quar`, size: 1 },
    })),
  }])
}

const rowsOf = (table: 'scans' | 'detections' | 'quarantine_items', hostId: number) => {
  if (table === 'scans')
    return Number(db.selectFrom('scans').where('host_id', '=', hostId).count())
  if (table === 'detections')
    return Number(db.selectFrom('detections').where(db.raw('scan_id IN (SELECT id FROM scans WHERE host_id = ?)', [hostId])).count())
  return Number(db.selectFrom('quarantine_items').where(db.raw('detection_id IN (SELECT detections.id FROM detections INNER JOIN scans ON scans.id = detections.scan_id WHERE scans.host_id = ?)', [hostId])).count())
}

describe.skipIf(onPostgres)('removing a host', () => {
  let gone = 0
  let kept = 0

  beforeAll(async () => {
    await freshDatabase()
    const goneHost = authenticateHost(enrolHost({ token: createEnrolmentToken('removal'), name: 'removal-gone', platform: 'linux', role: 'server' }).credential)!
    const keptHost = authenticateHost(enrolHost({ token: createEnrolmentToken('removal'), name: 'removal-kept', platform: 'linux', role: 'server' }).credential)!
    gone = Number(goneHost.id)
    kept = Number(keptHost.id)
    scanWithDetections(goneHost, 'gone-1', 40)
    scanWithDetections(goneHost, 'gone-2', 25)
    scanWithDetections(keptHost, 'kept-1', 7)
  }, 60_000)

  it('deletes every scan, detection and quarantine record of that host, and no other', () => {
    expect(rowsOf('detections', gone)).toBe(65)
    expect(rowsOf('quarantine_items', gone)).toBe(65)
    revokeHost(gone)
    removeHost(gone, 'test', 'decommissioned')
    for (const table of ['scans', 'detections', 'quarantine_items'] as const)
      expect(rowsOf(table, gone)).toBe(0)
    expect(Number(db.selectFrom('hosts').where('id', '=', gone).count())).toBe(0)
    expect(rowsOf('scans', kept)).toBe(1)
    expect(rowsOf('detections', kept)).toBe(7)
    expect(rowsOf('quarantine_items', kept)).toBe(7)
    // Nothing of the removed host is left behind, under any key.
    expect(Number(db.selectFrom('detections').count())).toBe(7)
    expect(Number(db.selectFrom('quarantine_items').count())).toBe(7)
  })
})
