import { describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { GuardianApiError, ReportSpool, SpoolEntryTooLargeError } from '../src/index'
import type { GuardianApiClient, SpoolPayload } from '../src/index'

function workspace(): { dir: string, cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-spool-'))
  return { dir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) }
}

const payload = (label: string): SpoolPayload => ({ kind: 'waf', events: [{ label } as never] })

/** An API whose WAF ingest fails with the error each event's label names, or succeeds. */
function api(errors: Record<string, Error>): GuardianApiClient {
  return {
    ingestWaf: async (events: Array<{ label: string }>) => {
      const err = errors[events[0]!.label]
      if (err)
        throw err
      return { created: events.length }
    },
  } as unknown as GuardianApiClient
}

describe('report spool', () => {
  it('sets aside a report the server refuses and retries one it could not take yet', async () => {
    const { dir, cleanup } = workspace()
    try {
      const spool = new ReportSpool(dir, { baseBackoffMs: 1_000 })
      spool.enqueue(payload('invalid'), 'k1', 1_000)
      spool.enqueue(payload('busy'), 'k2', 1_000)
      spool.enqueue(payload('fine'), 'k3', 1_000)
      const server = api({
        invalid: new GuardianApiError(422, 'events[0].ip is not an address'),
        busy: new GuardianApiError(503, 'Service Unavailable'),
      })

      const first = await spool.flush(server, { nowMs: 10_000 })
      expect(first).toEqual({ flushed: 1, failed: 1, deferred: 0, remaining: 1, rejected: 1 })
      const [refused] = spool.listRejected()
      expect(refused!.idempotencyKey).toBe('k1')
      expect(refused!.lastError).toBe('events[0].ip is not an address')
      expect(spool.stats()).toMatchObject({ pending: 1, rejected: 1 })

      // The refused report is not sent again; the unavailable one is, after its backoff.
      const [waiting] = spool.list()
      expect(waiting!.idempotencyKey).toBe('k2')
      expect(waiting!.nextAttemptAtMs).toBe(11_000)
      expect((await spool.flush(server, { nowMs: 10_900 })).deferred).toBe(1)
      const again = await spool.flush(api({}), { nowMs: 11_000 })
      expect(again).toEqual({ flushed: 1, failed: 0, deferred: 0, remaining: 0, rejected: 0 })
      expect(spool.listRejected()).toHaveLength(1)
    }
    finally {
      cleanup()
    }
  })

  it('keeps only the newest refused reports', async () => {
    const { dir, cleanup } = workspace()
    try {
      const spool = new ReportSpool(dir, { maxRejected: 2 })
      for (const [i, label] of ['a', 'b', 'c'].entries())
        spool.enqueue(payload(label), label, 1_000 + i)
      await spool.flush(api({ a: new GuardianApiError(400, 'bad'), b: new GuardianApiError(413, 'big'), c: new GuardianApiError(422, 'invalid') }), { nowMs: 5_000 })
      expect(spool.listRejected().map(e => e.idempotencyKey)).toEqual(['b', 'c'])
    }
    finally {
      cleanup()
    }
  })

  it('refuses a report larger than the spool, and records what it drops to stay in bounds', () => {
    const { dir, cleanup } = workspace()
    try {
      const spool = new ReportSpool(dir, { maxEntries: 2, maxBytes: 16 * 1024 })
      expect(() => spool.enqueue(payload('x'.repeat(17 * 1024)), 'huge', 1_000)).toThrow(SpoolEntryTooLargeError)
      expect(spool.stats()).toMatchObject({ pending: 0, evicted: 0, lastEvictedAt: null })

      spool.enqueue(payload('one'), 'one', 1_000)
      spool.enqueue(payload('two'), 'two', 2_000)
      spool.enqueue(payload('three'), 'three', 3_000)
      expect(spool.list().map(e => e.idempotencyKey)).toEqual(['two', 'three'])
      expect(spool.stats()).toMatchObject({ pending: 2, evicted: 1, lastEvictedAt: new Date(3_000).toISOString() })

      // Bytes too: three entries of about 7 KiB do not fit in 16 KiB, so the oldest goes.
      const bySize = new ReportSpool(path.join(dir, 'bytes'), { maxBytes: 16 * 1024 })
      for (const [i, label] of ['p', 'q', 'r'].entries())
        bySize.enqueue(payload(label.repeat(7 * 1024)), label, 1_000 + i)
      expect(bySize.list().map(e => e.idempotencyKey)).toEqual(['q', 'r'])
      expect(bySize.stats().evicted).toBe(1)
    }
    finally {
      cleanup()
    }
  })
})
