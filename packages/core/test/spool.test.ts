import { describe, expect, it, spyOn } from 'bun:test'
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
      const spool = new ReportSpool(dir, { baseBackoffMs: 1_000, random: () => 0 })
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
      expect(waiting!.nextAttemptAtMs).toBe(10_500)
      expect((await spool.flush(server, { nowMs: 10_400 })).deferred).toBe(1)
      const again = await spool.flush(api({}), { nowMs: 10_500 })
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

  it('spreads retries over the upper half of each backoff, up to the cap', async () => {
    const { dir, cleanup } = workspace()
    try {
      const unavailable = api({ x: new Error('connect ECONNREFUSED') })
      const waits: number[] = []
      for (const random of [0, 0.999999]) {
        const spool = new ReportSpool(path.join(dir, String(random)), { baseBackoffMs: 1_000, maxBackoffMs: 4_000, random: () => random })
        spool.enqueue(payload('x'), 'x', 0)
        let now = 0
        for (let attempt = 0; attempt < 4; attempt++) {
          await spool.flush(unavailable, { nowMs: now })
          const next = spool.list()[0]!.nextAttemptAtMs
          waits.push(next - now)
          now = next
        }
      }
      expect(waits).toEqual([500, 1_000, 2_000, 2_000, 1_000, 2_000, 4_000, 4_000])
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

  it('finds a queued duplicate by file name, reading only the entry it names', () => {
    const { dir, cleanup } = workspace()
    try {
      const spool = new ReportSpool(dir)
      for (let i = 0; i < 50; i++)
        spool.enqueue(payload(`r${i}`), `key-${i}`, 1_000 + i)
      // An entry queued before keys were part of names is still found.
      const legacy = { id: '000000000000500-0001-abcdef12', idempotencyKey: 'legacy', createdAt: new Date(500).toISOString(), attempts: 0, nextAttemptAtMs: 500, payload: payload('old') }
      fs.writeFileSync(path.join(dir, `${legacy.id}.json`), JSON.stringify(legacy))

      const reads = spyOn(fs, 'readFileSync')
      try {
        spool.enqueue(payload('new'), 'key-new', 9_000)
        // Only the one entry whose name cannot carry a key is read.
        expect(reads).toHaveBeenCalledTimes(1)
        reads.mockClear()
        expect(spool.enqueue(payload('r7'), 'key-7', 9_001).id).toBe(spool.list().find(e => e.idempotencyKey === 'key-7')!.id)
        reads.mockClear()
        expect(spool.enqueue(payload('old'), 'legacy', 9_002).id).toBe(legacy.id)
      }
      finally {
        reads.mockRestore()
      }
      expect(spool.stats().pending).toBe(52)
    }
    finally {
      cleanup()
    }
  })

  it('tells the server how long a findings or CVE report was held', async () => {
    const { dir, cleanup } = workspace()
    try {
      const spool = new ReportSpool(dir)
      const coverage = { completedChecks: ['ssh.root_login'], suppressedKeys: [] }
      spool.enqueue({ kind: 'findings', findings: [], coverage }, 'findings', 10_000)
      spool.enqueue({ kind: 'cve', inventoryRun: 'run-1', exposures: [] }, 'cve', 10_000)
      const sent: unknown[][] = []
      const server = {
        ingestFindings: async (...args: unknown[]) => { sent.push(['findings', ...args]) },
        ingestCve: async (...args: unknown[]) => { sent.push(['cve', ...args]) },
      } as unknown as GuardianApiClient
      await spool.flush(server, { nowMs: 72_500 })
      // 62.5 seconds, rounded up: a run made since is never taken for the older one.
      expect(sent.sort((a, b) => String(a[0]).localeCompare(String(b[0])))).toEqual([['cve', 'run-1', [], 63], ['findings', [], coverage, 63]])
    }
    finally {
      cleanup()
    }
  })
})
