import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { queueRemoteHostCommand } from '../../app/Guardian/operator/hosts'
import {
  HOST_COMMAND_ACK_TTL_MS,
  HOST_COMMAND_DELIVERY_TTL_MS,
  ackHostCommand,
  authenticateHost,
  createEnrolmentToken,
  enrolHost,
  listPendingCommandsForHost,
  pollHostCommands,
  revokeHost,
} from '../../app/Guardian/ingest'
import { pruneExpiredTelemetry } from '../../app/Guardian/retention'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

function enrol(name: string) {
  const enrolled = enrolHost({ token: createEnrolmentToken(name, 2), name, platform: 'linux', role: 'server' })
  return { hostId: enrolled.hostId, host: authenticateHost(enrolled.credential)! }
}

function scanNow(hostId: number): number {
  return queueRemoteHostCommand(hostId, { kind: 'scan_now', payload: { path: '/srv' } }, 'ops@example.test').id
}

function statusOf(id: number): string {
  return String((db.selectFrom('host_commands').select(['status']).where('id', '=', id).first() as { status: string }).status)
}

describe.skipIf(onPostgres)('host command lifecycle', () => {
  beforeAll(async () => {
    await freshDatabase()
  })

  it('answers a repeated ack the same way and refuses one that contradicts it', () => {
    const { hostId, host } = enrol('ack-host')
    const id = scanNow(hostId)
    pollHostCommands(host)
    expect(ackHostCommand(host, id, { status: 'completed', result: { files: 3 } })).toEqual({ id, status: 'completed' })
    // The daemon resends an ack whose answer it lost.
    expect(ackHostCommand(host, id, { status: 'completed', result: { files: 3 } })).toEqual({ id, status: 'completed' })
    expect(() => ackHostCommand(host, id, { status: 'failed' })).toThrow(/already completed/)
    expect(statusOf(id)).toBe('completed')
  })

  it('expires a command nobody collected, and one a host collected and never reported on', () => {
    const { hostId, host } = enrol('expiry-host')
    const uncollected = scanNow(hostId)
    const unreported = scanNow(hostId)
    const fresh = scanNow(hostId)
    const ago = (ms: number) => new Date(Date.now() - ms - 60_000).toISOString()
    db.updateTable('host_commands').set({ created_at: ago(HOST_COMMAND_DELIVERY_TTL_MS) }).where('id', '=', uncollected).execute()
    db.updateTable('host_commands').set({ status: 'delivered', delivered_at: ago(HOST_COMMAND_ACK_TTL_MS) }).where('id', '=', unreported).execute()

    // A crashed host polling again is no longer handed the command it never finished.
    expect(pollHostCommands(host).map(c => c.id)).toEqual([fresh])
    expect(statusOf(uncollected)).toBe('expired')
    expect(statusOf(unreported)).toBe('expired')
    expect(() => ackHostCommand(host, unreported, { status: 'completed' })).toThrow(/already expired/)

    // Retention prunes expired commands once they are past its window like any finished one.
    const pruned = pruneExpiredTelemetry({ nowMs: Date.now() + 40 * 86_400_000 })
    expect(pruned.deleted.hostCommands).toBeGreaterThanOrEqual(2)
    expect(db.selectFrom('host_commands').select(['id']).where('id', 'in', [uncollected, unreported]).get()).toEqual([])
  })

  it('cancels what a host had waiting when it is revoked', () => {
    const { hostId } = enrol('revoked-host')
    const id = scanNow(hostId)
    revokeHost(hostId)
    expect(statusOf(id)).toBe('cancelled')
    expect(listPendingCommandsForHost(hostId)).toEqual([])
  })
})
