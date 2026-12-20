import { beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { recordAudit } from '../../app/Guardian/audit'
import { createEnrolmentToken, enrolHost } from '../../app/Guardian/ingest'
import { buildPostgresMonthlyPartitionSql, pruneExpiredTelemetry, writeAuditLogsArchive } from '../../app/Guardian/retention'
import PruneTelemetry from '../../app/Jobs/PruneTelemetry'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe('Postgres monthly partition DDL generator (#55)', () => {
  it('generates idempotent monthly RANGE partition statements across year boundaries', () => {
    const sql = buildPostgresMonthlyPartitionSql({
      table: 'waf_events',
      startMonth: '2026-11',
      months: 3,
      dropOlderThanMonth: '2026-08',
    })
    expect(sql.createStatements.length).toBe(3)
    expect(sql.createStatements[0]).toContain('"waf_events_2026_11" PARTITION OF "waf_events"')
    expect(sql.createStatements[1]).toContain("'2026-12-01T00:00:00Z') TO ('2027-01-01T00:00:00Z')")
    expect(sql.createStatements[2]).toContain('"waf_events_2027_01"')
    expect(sql.dropStatements[0]).toBe('DROP TABLE IF EXISTS "waf_events_2026_08";')

    expect(() => buildPostgresMonthlyPartitionSql({ table: 'audit_logs' as any, startMonth: '2026-12', months: 1 })).toThrow()
    expect(() => buildPostgresMonthlyPartitionSql({ table: 'waf_events', startMonth: '2026-13', months: 1 })).toThrow()
  })
})

describe.skipIf(onPostgres)('automated retention pruning and audit log archival (#55)', () => {
  let operator: { id: number }
  let hostId = 0

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'Ret Operator', email: 'ret-op@example.test', password: 'password-for-retention' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('admin', guard))
      await createRole('admin', guard)
    await assignRole(operator.id, 'admin', guard)

    const token = createEnrolmentToken('ret-host', 2)
    const enrolled = enrolHost({ token, name: 'ret-node-1', platform: 'linux', role: 'server' })
    hostId = enrolled.hostId
  })

  it('prunes expired telemetry in bounded batches while preserving held quarantine items, pending commands, and audit logs', async () => {
    const nowMs = Date.parse('2026-12-06T12:00:00Z')
    const oldIso = new Date(nowMs - 200 * 86_400_000).toISOString()
    const freshIso = new Date(nowMs - 2 * 86_400_000).toISOString()

    // Insert 5 expired WAF events and 2 fresh WAF events.
    for (let i = 0; i < 5; i++) {
      db.insertInto('waf_events').values({
        host_id: hostId,
        event_id: `old-waf-${i}`,
        occurred_at: oldIso,
        site: 'app.example',
        rule_id: 942100,
        anomaly_score: 5,
        action: 'logged',
        client_ip: '198.51.100.1',
        method: 'GET',
        path: '/old',
        messages: '[]',
        uuid: crypto.randomUUID(),
        created_at: oldIso,
      }).execute()
    }
    for (let i = 0; i < 2; i++) {
      db.insertInto('waf_events').values({
        host_id: hostId,
        event_id: `fresh-waf-${i}`,
        occurred_at: freshIso,
        site: 'app.example',
        rule_id: 942100,
        anomaly_score: 5,
        action: 'blocked',
        client_ip: '198.51.100.2',
        method: 'GET',
        path: '/fresh',
        messages: '[]',
        uuid: crypto.randomUUID(),
        created_at: freshIso,
      }).execute()
    }

    // Insert an old scan with a non-held detection (should be pruned) AND an old scan with a held quarantine detection (must be preserved).
    db.insertInto('scans').values({
      host_id: hostId,
      scan_key: 'old-prunable-scan',
      target: '/tmp',
      trigger: 'manual',
      started_at: oldIso,
      finished_at: oldIso,
      files: 1,
      bytes: 10,
      infected: 1,
      errors: 0,
      uuid: crypto.randomUUID(),
      created_at: oldIso,
    }).execute()
    const prunableScan = db.selectFrom('scans').select(['id']).where('scan_key', '=', 'old-prunable-scan').first() as { id: number }

    db.insertInto('detections').values({
      scan_id: prunableScan.id,
      path: '/tmp/old.bin',
      signature: 'Old.Test',
      source: 'clamav',
      severity: 'low',
      action: 'reported',
      uuid: crypto.randomUUID(),
      created_at: oldIso,
    }).execute()

    db.insertInto('scans').values({
      host_id: hostId,
      scan_key: 'old-held-scan',
      target: '/var/www',
      trigger: 'upload',
      started_at: oldIso,
      finished_at: oldIso,
      files: 1,
      bytes: 68,
      infected: 1,
      errors: 0,
      uuid: crypto.randomUUID(),
      created_at: oldIso,
    }).execute()
    const heldScan = db.selectFrom('scans').select(['id']).where('scan_key', '=', 'old-held-scan').first() as { id: number }

    db.insertInto('detections').values({
      scan_id: heldScan.id,
      path: '/var/www/held.bin',
      signature: 'Held.Quarantine.Sig',
      source: 'guardian',
      severity: 'critical',
      action: 'quarantined',
      uuid: crypto.randomUUID(),
      created_at: oldIso,
    }).execute()
    const heldDet = db.selectFrom('detections').select(['id']).where('scan_id', '=', heldScan.id).first() as { id: number }

    db.insertInto('quarantine_items').values({
      detection_id: heldDet.id,
      host_id: hostId,
      stored_at: '/var/lib/guardian/quarantine/held.quar',
      original_path: '/var/www/held.bin',
      size: 68,
      signature: 'Held.Quarantine.Sig',
      state: 'held',
      uuid: crypto.randomUUID(),
      created_at: oldIso,
      updated_at: oldIso,
    }).execute()

    // An old completed command (prunable), a pending one no host collected in 200 days (expired,
    // and kept until it is itself past the window) and a fresh pending one (left alone).
    db.insertInto('host_commands').values({
      host_id: hostId,
      kind: 'policy_sync',
      payload: '{}',
      status: 'completed',
      issued_by: 'op@example.test',
      override_signature: false,
      completed_at: oldIso,
      uuid: crypto.randomUUID(),
      created_at: oldIso,
      updated_at: oldIso,
    }).execute()
    db.insertInto('host_commands').values({
      host_id: hostId,
      kind: 'quarantine_restore',
      payload: '{}',
      status: 'pending',
      issued_by: 'op@example.test',
      override_signature: false,
      uuid: crypto.randomUUID(),
      created_at: oldIso,
      updated_at: oldIso,
    }).execute()
    db.insertInto('host_commands').values({
      host_id: hostId,
      kind: 'scan_now',
      payload: '{}',
      status: 'pending',
      issued_by: 'op@example.test',
      override_signature: false,
      uuid: crypto.randomUUID(),
      created_at: freshIso,
      updated_at: freshIso,
    }).execute()

    // Ensure at least one historical audit log exists.
    recordAudit({ actor: 'ret-op@example.test', action: 'test.historical', targetType: 'host', targetId: hostId })
    const auditBefore = (db.selectFrom('audit_logs').select(['id']).get() as Array<{ id: number }>).length

    const result = pruneExpiredTelemetry({
      nowMs,
      policy: {
        wafEventsDays: 30,
        scansDays: 90,
        detectionsDays: 180,
        hostCommandsDays: 30,
        batchSize: 2,
      },
      actor: 'test:retention',
    })

    expect(result.deleted.wafEvents).toBeGreaterThanOrEqual(5)
    expect(result.deleted.detections).toBeGreaterThanOrEqual(1)
    expect(result.deleted.scans).toBeGreaterThanOrEqual(1)
    expect(result.deleted.hostCommands).toBeGreaterThanOrEqual(1)
    expect(result.preserved.heldQuarantineDetections).toBeGreaterThanOrEqual(1)
    expect(result.preserved.activeScans).toBeGreaterThanOrEqual(1)
    // 5 waf events in batchSize 2 = 3 batches, + at least 1 det + 1 scan + 1 cmd = >= 6 batches.
    expect(result.batchesExecuted).toBeGreaterThanOrEqual(6)

    // Verify surviving records owned by our retention test host
    const remainingWaf = db.selectFrom('waf_events').select(['id', 'event_id']).where('host_id', '=', hostId).get() as Array<{ id: number, event_id: string }>
    expect(remainingWaf.length).toBe(2)
    expect(remainingWaf.every(w => w.event_id.startsWith('fresh-waf-'))).toBe(true)

    const remainingScans = db.selectFrom('scans').select(['id', 'scan_key']).where('host_id', '=', hostId).get() as Array<{ id: number, scan_key: string }>
    expect(remainingScans.length).toBe(1)
    expect(remainingScans[0]?.scan_key).toBe('old-held-scan')

    const remainingDets = db.selectFrom('detections').select(['id']).where('scan_id', '=', heldScan.id).get() as unknown[]
    expect(remainingDets.length).toBe(1)

    const remainingCmds = db.selectFrom('host_commands').select(['kind', 'status']).where('host_id', '=', hostId).orderBy('id', 'asc').get() as Array<{ kind: string, status: string }>
    expect(remainingCmds).toEqual([
      { kind: 'quarantine_restore', status: 'expired' },
      { kind: 'scan_now', status: 'pending' },
    ])

    // Audit logs grew by 1 (the telemetry.pruned audit entry) and none were deleted.
    const auditAfter = (db.selectFrom('audit_logs').select(['id']).get() as Array<{ id: number }>).length
    expect(auditAfter).toBe(auditBefore + 1)

    // Archival export returns NDJSON without deleting rows.
    const archive = writeAuditLogsArchive()
    const ndjson = fs.readFileSync(archive.path, 'utf8')
    fs.rmSync(path.dirname(archive.path), { recursive: true, force: true })
    expect(archive.count).toBe(auditAfter)
    expect(ndjson.trim().split('\n').length).toBe(auditAfter)
    expect(ndjson).toContain('telemetry.pruned')

    // Verify PruneTelemetry job executes cleanly and operator HTTP routes work.
    const handle = PruneTelemetry.handle
    if (typeof handle !== 'function')
      throw new TypeError('PruneTelemetry names no handler to run')
    const jobRes = await handle({})
    expect(jobRes).toBeDefined()

    const retRes = await http.get('/api/operator/retention', { actingAs: operator })
    expect(retRes.status).toBe(200)
    const retBody = await retRes.json() as { policy: { wafEventsDays: number }, postgresPartitions: { createStatements: string[] } }
    expect(retBody.policy.wafEventsDays).toBe(30)
    expect(retBody.postgresPartitions.createStatements.length).toBe(3)

    const archRes = await http.get('/api/operator/audit-logs/archive', { actingAs: operator })
    expect(archRes.status).toBe(200)
    expect(archRes.headers.get('content-type')).toContain('application/x-ndjson')
  })

  it('prunes page by page, whatever mix of old and fresh rows and timestamp forms a page holds', () => {
    const nowMs = Date.parse('2026-12-06T12:00:00Z')
    const day = 86_400_000
    const iso = (ms: number) => new Date(ms).toISOString()
    // The form SQLite's CURRENT_TIMESTAMP and the ORM write: no zone, read as UTC.
    const plain = (ms: number) => iso(ms).replace('T', ' ').slice(0, 19)

    // Old and fresh events interleaved, so pages of 3 hold every mix, including a page with
    // nothing to delete between two that have.
    const pattern = ['old', 'fresh', 'fresh', 'old', 'old', 'old', 'fresh', 'fresh', 'fresh', 'old', 'fresh']
    pattern.forEach((age, i) => {
      const at = iso(nowMs - (age === 'old' ? 40 : 1) * day)
      db.insertInto('waf_events').values({
        host_id: hostId,
        event_id: `page-${age}-${i}`,
        occurred_at: at,
        site: 'paging.example',
        rule_id: 942100,
        anomaly_score: 5,
        action: 'logged',
        client_ip: '198.51.100.9',
        method: 'GET',
        path: '/',
        messages: '[]',
        uuid: crypto.randomUUID(),
        created_at: at,
      }).execute()
    })

    db.insertInto('scans').values({
      host_id: hostId,
      scan_key: 'paging-scan',
      target: '/srv',
      trigger: 'manual',
      started_at: iso(nowMs - day),
      finished_at: iso(nowMs - day),
      files: 2,
      bytes: 20,
      infected: 2,
      errors: 0,
      uuid: crypto.randomUUID(),
      created_at: iso(nowMs - day),
    }).execute()
    const scan = db.selectFrom('scans').select(['id']).where('scan_key', '=', 'paging-scan').first() as { id: number }
    for (const [signature, createdAt] of [['Paging.Old', plain(nowMs - 200 * day)], ['Paging.Fresh', plain(nowMs - 3 * 3_600_000)]] as const) {
      db.insertInto('detections').values({
        scan_id: scan.id,
        path: `/srv/${signature}`,
        signature,
        source: 'clamav',
        severity: 'low',
        action: 'reported',
        uuid: crypto.randomUUID(),
        created_at: createdAt,
      }).execute()
    }

    const result = pruneExpiredTelemetry({
      nowMs,
      policy: { wafEventsDays: 30, scansDays: 90, detectionsDays: 180, hostCommandsDays: 30, batchSize: 3 },
      actor: 'test:retention',
    })

    const oldEvents = pattern.filter(a => a === 'old').length
    expect(result.deleted.wafEvents).toBe(oldEvents)
    const left = (db.selectFrom('waf_events').select(['event_id']).where('site', '=', 'paging.example').get() as Array<{ event_id: string }>)
      .map(e => e.event_id)
      .sort()
    expect(left).toEqual(pattern.map((a, i) => `page-${a}-${i}`).filter(id => id.startsWith('page-fresh-')).sort())

    const detections = (db.selectFrom('detections').select(['signature']).where('scan_id', '=', scan.id).get() as Array<{ signature: string }>).map(d => d.signature)
    expect(detections).toEqual(['Paging.Fresh'])
  })
})
