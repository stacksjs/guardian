import { afterEach, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { defaultPolicy, EICAR_TEST_STRING, type EngineClientOptions, type HostCommand, QuarantineStore, saveEnrolmentConfig } from '@guardian/core'
import { AckJournal } from '../src/ack-journal'
import { tickLogger } from '../src/commands/daemon'
import { GuardianDaemonAgent } from '../src/daemon-loop'
import { loadHostPolicy, resolveHostPolicy, saveSyncedPolicy } from '../src/host-policy'

const dirs: string[] = []
function dataDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-daemon-commands-'))
  dirs.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of dirs.splice(0))
    fs.rmSync(dir, { recursive: true, force: true })
})

const ENROLMENT = 'https://guardian.example#7'

function enrol(dir: string): void {
  saveEnrolmentConfig(path.join(dir, 'enrolment.json'), {
    serverUrl: 'https://guardian.example',
    hostId: 7,
    hostName: 'box',
    nodeId: 'n',
    credential: 'test-credential',
    feedKey: null,
    enrolledAt: '2026-01-01T00:00:00.000Z',
  })
}

/** A Guardian server that offers `commands` until each is acknowledged, and answers acks with `ack`. */
function server(commands: HostCommand[], ack: (id: number) => number = () => 200) {
  const open = new Map(commands.map(c => [c.id, c]))
  const acks: Array<{ id: number, status: string, result: Record<string, unknown> }> = []
  const heartbeats: Array<{ databaseVersion?: string, protection: Record<string, unknown> }> = []
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input)
    const id = Number(/\/commands\/(\d+)\/ack$/.exec(url)?.[1])
    if (id) {
      acks.push({ id, ...JSON.parse(String(init?.body)) })
      const status = ack(id)
      if (status !== 200)
        return json({ error: `Host command ${id} is already expired.` }, status)
      open.delete(id)
      return json({ id, status: 'completed' })
    }
    if (url.endsWith('/api/hosts/commands'))
      return json({ commands: [...open.values()] })
    if (url.endsWith('/api/ingest/heartbeat'))
      heartbeats.push(JSON.parse(String(init?.body)))
    return json({ ok: true, created: 1, replayed: 0 })
  }) as unknown as typeof fetch
  return { fetchImpl, acks, heartbeats, open }
}

function command(id: number, kind: HostCommand['kind'], payload: Record<string, unknown>): HostCommand {
  return { id, kind, payload, status: 'pending', overrideSignature: true, reason: null, issuedBy: 'op', createdAt: null } as unknown as HostCommand
}

describe('daemon command acknowledgements', () => {
  it('drops an outcome the server refuses for good and carries on with later commands', async () => {
    for (const refusal of [404, 409]) {
      const dir = dataDir()
      enrol(dir)
      new AckJournal(path.join(dir, 'pending-acks.json'), ENROLMENT).record(3, { kind: 'quarantine_restore', status: 'completed', result: {} })
      const target = path.join(dir, 'work')
      fs.mkdirSync(target)
      fs.writeFileSync(path.join(target, 'a.txt'), 'hello')
      const srv = server([command(4, 'scan_now', { path: target })], id => id === 3 ? refusal : 200)
      const agent = new GuardianDaemonAgent({ dataDir: dir, fetchImpl: srv.fetchImpl })
      const tick = await agent.runTick()
      expect(tick.commandsExecuted.map(c => [c.commandId, c.status])).toEqual([[4, 'completed']])
      expect(tick.error).toContain('refused the outcome of command #3')
      const next = await agent.runTick()
      expect(next.error).toBeUndefined()
      expect(srv.acks.map(a => a.id)).toEqual([3, 4])
      await agent.stop()
    }
  })

  it('keeps an outcome whose ack failed for a passing reason', async () => {
    const dir = dataDir()
    enrol(dir)
    const journal = new AckJournal(path.join(dir, 'pending-acks.json'), ENROLMENT)
    journal.record(3, { kind: 'feed_update', status: 'completed', result: {} })
    let status = 503
    const srv = server([], () => status)
    const agent = new GuardianDaemonAgent({ dataDir: dir, fetchImpl: srv.fetchImpl })
    await agent.runTick()
    expect(journal.unacknowledged().map(e => e.id)).toEqual([3])
    status = 200
    await agent.runTick()
    expect(journal.unacknowledged()).toEqual([])
    await agent.stop()
  })

  it('reports a scan the daemon died in instead of running it on every restart', async () => {
    const dir = dataDir()
    enrol(dir)
    new AckJournal(path.join(dir, 'pending-acks.json'), ENROLMENT).record(5, { kind: 'scan_now', status: 'started' })
    const srv = server([command(5, 'scan_now', { path: dir })])
    const agent = new GuardianDaemonAgent({ dataDir: dir, fetchImpl: srv.fetchImpl })
    const tick = await agent.runTick()
    expect(tick.commandsExecuted[0]).toMatchObject({ commandId: 5, status: 'failed', result: { error: expect.stringContaining('not run again') } })
    await agent.stop()
  })

  it('completes a restore that was already done when the daemon died before saying so', async () => {
    const dir = dataDir()
    enrol(dir)
    const file = path.join(dir, 'restore.com')
    fs.writeFileSync(file, EICAR_TEST_STRING)
    const store = new QuarantineStore(path.join(dir, 'quarantine'))
    const record = store.quarantineFile(file, { signature: 'Eicar', source: 'guardian', severity: 'high' })
    await store.restore(record.id, { overrideSignature: true, reason: 'false positive', rescan: async () => null })
    new AckJournal(path.join(dir, 'pending-acks.json'), ENROLMENT).record(6, { kind: 'quarantine_restore', status: 'started' })
    const srv = server([command(6, 'quarantine_restore', { localId: record.id })])
    const agent = new GuardianDaemonAgent({ dataDir: dir, fetchImpl: srv.fetchImpl })
    const tick = await agent.runTick()
    expect(tick.commandsExecuted[0]).toMatchObject({ status: 'completed', result: { state: 'restored', alreadyDone: true } })
    await agent.stop()
  })

  it('ignores entries from another enrolment and sets a corrupt journal aside', () => {
    const file = path.join(dataDir(), 'pending-acks.json')
    new AckJournal(file, 'https://old.example#1').record(5, { kind: 'scan_now', status: 'completed', result: {} })
    expect(new AckJournal(file, ENROLMENT).get(5)).toBeNull()

    fs.writeFileSync(file, '{"5": {"kind": ')
    const journal = new AckJournal(file, ENROLMENT)
    expect(journal.unacknowledged()).toEqual([])
    expect(fs.existsSync(`${file}.corrupt`)).toBe(true)
    journal.record(8, { kind: 'policy_sync', status: 'completed', result: {} })
    expect(journal.unacknowledged().map(e => e.id)).toEqual([8])
  })
})

describe('the daemon and its signature database', () => {
  it('loads a replaced database, reports only a loaded one, and keeps the old one when the new is bad', async () => {
    const dir = dataDir()
    enrol(dir)
    const db = path.join(dir, `${'signatures-'.repeat(5)}.zavdb`)
    fs.writeFileSync(db, 'one')
    const loaded: string[] = []
    const verdict = { clean: true, signature: null, source: 'clamav' as const, severity: 'info' as const, sha256: '', bytes: 0 }
    const engineOptions: EngineClientOptions = {
      dbPath: db,
      ffiLoader: async () => ({
        version: () => 'test',
        open: () => ({
          scanBuffer: () => verdict,
          reload: (file: string) => {
            const content = fs.readFileSync(file, 'utf8')
            if (content === 'bad')
              throw new Error('database signature rejected')
            loaded.push(content)
          },
        }),
      }),
    }
    const srv = server([])
    const agent = new GuardianDaemonAgent({ dataDir: dir, fetchImpl: srv.fetchImpl, engineOptions })
    await agent.runTick()
    await agent.runTick()
    expect(loaded).toEqual([])
    // The server takes at most 40 characters and refuses the whole heartbeat past that.
    expect(srv.heartbeats[0]?.databaseVersion?.length).toBe(40)

    fs.writeFileSync(db, 'two!')
    await agent.runTick()
    expect(loaded).toEqual(['two!'])
    expect(srv.heartbeats.at(-1)?.protection.degradedReason).toBeNull()

    fs.writeFileSync(db, 'bad')
    await agent.runTick()
    await agent.runTick()
    expect(srv.heartbeats.at(-1)?.protection).toMatchObject({ coverage: 'native', degradedReason: expect.stringContaining('previous one is still in use') })
    await agent.stop()

    const bare = server([])
    const without = new GuardianDaemonAgent({ dataDir: dir, fetchImpl: bare.fetchImpl, engineOptions: { dbPath: undefined } })
    await without.runTick()
    expect(bare.heartbeats[0]?.databaseVersion).toBeUndefined()
    expect(bare.heartbeats[0]?.protection.coverage).toBe('baseline')
    await without.stop()
  })
})

describe('the host policy in force', () => {
  it('lays the server policy over the local one on each read, and keeps both sets of suppressions', () => {
    const dir = dataDir()
    const local = path.join(dir, 'policy.local.json')
    fs.writeFileSync(local, JSON.stringify({ name: 'local', exclusions: ['**/a/**'] }))
    saveSyncedPolicy(dir, {
      policy: { ...defaultPolicy(), name: 'server', exclusions: ['**/s/**'], suppressions: [{ findingKey: 'from-policy', reason: 'accepted' }] },
      suppressions: [{ findingKey: 'from-finding', reason: 'accepted' }],
    })
    expect(loadHostPolicy(dir).name).toBe('server')
    expect(loadHostPolicy(dir).suppressions.map(s => s.findingKey).sort()).toEqual(['from-finding', 'from-policy'])

    // Changed after the sync: it applies at once, and what was taken out is gone.
    fs.writeFileSync(local, JSON.stringify({ name: 'local', exclusions: ['**/b/**'] }))
    expect(loadHostPolicy(dir).exclusions).toContain('**/b/**')
    expect(loadHostPolicy(dir).exclusions).not.toContain('**/a/**')

    fs.writeFileSync(local, '{ not json')
    expect(resolveHostPolicy(dir)).toMatchObject({ source: 'synced', policy: { name: 'server' }, problem: expect.stringContaining('policy.local.json is not a valid policy') })
  })

  it('keeps the local policy when the server assigns none, and reads a file from an earlier version', () => {
    const dir = dataDir()
    fs.writeFileSync(path.join(dir, 'policy.local.json'), JSON.stringify({ name: 'local', failClosed: false }))
    saveSyncedPolicy(dir, { policy: null, suppressions: [{ findingKey: 'k', reason: 'accepted' }] })
    expect(resolveHostPolicy(dir)).toMatchObject({ source: 'local', policy: { name: 'local', failClosed: false, suppressions: [{ findingKey: 'k' }] }, problem: null })

    fs.writeFileSync(path.join(dir, 'policy.json'), JSON.stringify({ ...defaultPolicy(), name: 'merged-earlier' }))
    expect(resolveHostPolicy(dir)).toMatchObject({ source: 'synced', policy: { name: 'merged-earlier' } })
  })
})

describe('the foreground daemon log', () => {
  it('logs an error once while it lasts, and its end', () => {
    const lines: string[] = []
    const log = tickLogger(line => lines.push(line))
    for (const error of [undefined, 'down', 'down', 'other', undefined, undefined])
      log({ timestamp: 'T', error })
    expect(lines).toEqual(['T Error: down', 'T Error: other', 'T Recovered: the last tick had no errors.'])
  })
})
