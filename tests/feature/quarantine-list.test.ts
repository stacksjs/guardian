import { beforeAll, describe, expect, it } from 'bun:test'
import { createEnrolmentToken, enrolHost, revokeHost } from '../../app/Guardian/ingest'
import { listQuarantineItems, queueQuarantineAction } from '../../app/Guardian/operator/quarantine'
import type { Severity } from '../../app/Guardian/severity'
import type { QuarantineState } from '../../packages/core/src/quarantine'
import { freshDatabase } from '../support/database'

const now = new Date().toISOString()

function scanFor(hostId: number, key: string): number {
  db.insertInto('scans').values({ host_id: hostId, scan_key: key, target: '/srv', trigger: 'manual', started_at: now, files: 1, bytes: 1, infected: 1, errors: 0, uuid: crypto.randomUUID(), created_at: now }).execute()
  return Number((db.selectFrom('scans').select(['id']).where('scan_key', '=', key).first() as { id: number }).id)
}

function detectionFor(scanId: number, signature: string, severity: Severity): number {
  const uuid = crypto.randomUUID()
  db.insertInto('detections').values({ scan_id: scanId, path: `/srv/${signature}`, signature, source: 'clamav', severity, action: 'quarantined', sha256: 'f'.repeat(64), uuid, created_at: now }).execute()
  return Number((db.selectFrom('detections').select(['id']).where('uuid', '=', uuid).first() as { id: number }).id)
}

function quarantine(values: { detectionId?: number, hostId?: number, state: QuarantineState, path: string }): number {
  const uuid = crypto.randomUUID()
  db.insertInto('quarantine_items').values({
    detection_id: values.detectionId ?? null,
    host_id: values.hostId ?? null,
    stored_at: `/var/lib/guardian/quarantine/${uuid}.quar`,
    original_path: values.path,
    size: 10,
    state: values.state,
    uuid,
    created_at: now,
    updated_at: now,
  }).execute()
  return Number((db.selectFrom('quarantine_items').select(['id']).where('uuid', '=', uuid).first() as { id: number }).id)
}

describe('the quarantine list reads only what its items name', () => {
  let alpha = 0
  let beta = 0
  let viaDetection = 0
  let direct = 0
  let restored = 0
  let local = 0

  beforeAll(async () => {
    await freshDatabase()
    alpha = enrolHost({ token: createEnrolmentToken('quarantine'), name: 'quarantine-alpha', platform: 'linux', role: 'server' }).hostId
    beta = enrolHost({ token: createEnrolmentToken('quarantine'), name: 'quarantine-beta', platform: 'linux', role: 'server' }).hostId
    const det = detectionFor(scanFor(alpha, 'q-alpha'), 'Win.Held', 'critical')
    // Many detections no item names, which the list has no reason to read.
    const noise = scanFor(beta, 'q-noise')
    for (let i = 0; i < 20; i++)
      detectionFor(noise, `Noise.${i}`, 'low')

    viaDetection = quarantine({ detectionId: det, state: 'held', path: '/srv/held-through-detection' })
    direct = quarantine({ hostId: beta, state: 'held', path: '/srv/held-on-beta' })
    restored = quarantine({ hostId: beta, state: 'restored', path: '/srv/restored-on-beta' })
    local = quarantine({ state: 'held', path: '/srv/held-locally' })
  }, 60_000)

  it('finds an item\'s host through its detection, and its signature and severity', () => {
    const item = listQuarantineItems().find(i => i.id === viaDetection)!
    expect(item).toMatchObject({ hostId: alpha, hostName: 'quarantine-alpha', signature: 'Win.Held', severity: 'critical', sha256: 'f'.repeat(64) })
    expect(listQuarantineItems().find(i => i.id === local)).toMatchObject({ hostId: 0, hostName: 'local' })
  })

  it('filters by state, host and id', () => {
    expect(listQuarantineItems().map(i => i.id)).toEqual([local, restored, direct, viaDetection])
    expect(listQuarantineItems({ state: 'held' }).map(i => i.id)).toEqual([local, direct, viaDetection])
    expect(listQuarantineItems({ hostId: beta }).map(i => i.id)).toEqual([restored, direct])
    expect(listQuarantineItems({ hostId: alpha, state: 'held' }).map(i => i.id)).toEqual([viaDetection])
    expect(listQuarantineItems({ ids: [viaDetection, restored] }).map(i => i.id)).toEqual([restored, viaDetection])
    expect(listQuarantineItems({ ids: [viaDetection, restored], state: 'held' }).map(i => i.id)).toEqual([viaDetection])
    expect(listQuarantineItems({ ids: [] })).toEqual([])
  })

  it('acts only on the items named, and refuses an id that is not one', () => {
    const base = { action: 'delete' as const, confirmed: true, reason: 'cleanup', actor: 'test' }
    expect(() => queueQuarantineAction({ ...base, ids: [Number.NaN], expectedCount: 1 })).toThrow('whole-number ids')
    expect(() => queueQuarantineAction({ ...base, ids: [999_999], expectedCount: 1 })).toThrow('Quarantine item 999999 not found.')
    expect(() => queueQuarantineAction({ ...base, ids: [restored], expectedCount: 1 })).toThrow('already restored')
    const queued = queueQuarantineAction({ ...base, ids: [direct], expectedCount: 1 })
    expect(queued.affectedHosts).toBe(1)
  })

  it('queues nothing for a file on a revoked host, whose agent can no longer collect it', () => {
    const { hostId } = enrolHost({ token: createEnrolmentToken('quarantine'), name: 'quarantine-revoked', platform: 'linux', role: 'server' })
    const item = quarantine({ hostId, state: 'held', path: '/srv/held-on-revoked' })
    revokeHost(hostId)
    const before = (db.selectFrom('host_commands').select(['id']).get() as unknown[]).length
    expect(() => queueQuarantineAction({ action: 'delete', ids: [item, direct], confirmed: true, expectedCount: 2, actor: 'ops@example.com' }))
      .toThrow('quarantine-revoked, whose credential is revoked')
    expect((db.selectFrom('host_commands').select(['id']).get() as unknown[]).length).toBe(before)
  })
})
