import { beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { EICAR_TEST_STRING, ReportSpool } from '../../packages/core/src'
import { runDaemonCommand, runEnrolCommand, runScanCommand } from '../../packages/cli/src/commands'
import { GuardianDaemonAgent } from '../../packages/cli/src/daemon-loop'
import { createEnrolmentToken } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

function createInProcessFetch(serverOnline: () => boolean): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    if (!serverOnline())
      throw new Error('ECONNREFUSED: Guardian server unreachable')

    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url)
    const method = (init?.method ?? 'GET').toUpperCase()
    const headers: Record<string, string> = {}
    if (init?.headers) {
      const h = new Headers(init.headers)
      const auth = h.get('authorization')
      if (auth)
        headers.Authorization = auth
    }
    const body = typeof init?.body === 'string' && init.body.length > 0 ? JSON.parse(init.body) : undefined

    if (method === 'GET')
      return http.get(`${url.pathname}${url.search}`, { headers })
    if (method === 'POST')
      return http.post(`${url.pathname}${url.search}`, { headers, body })
    if (method === 'PATCH')
      return http.patch(`${url.pathname}${url.search}`, { headers, body })
    if (method === 'DELETE')
      return http.delete(`${url.pathname}${url.search}`, { headers })
    throw new Error(`Unsupported method ${method}`)
  }) as unknown as typeof fetch
}

describe.skipIf(onPostgres)('autonomous guardian daemon loop and offline report spool (#56)', () => {
  let operator: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'Daemon Operator', email: 'daemon-op@example.test', password: 'password-for-daemon' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('admin', guard))
      await createRole('admin', guard)
    await assignRole(operator.id, 'admin', guard)
  })

  it('executes operator-queued quarantine restore/delete and policy_sync commands and acknowledges back to Guardian', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-daemon-e2e-'))
    const dataDir = path.join(tmpDir, 'data')
    const workDir = path.join(tmpDir, 'work')
    fs.mkdirSync(workDir, { recursive: true })

    try {
      let online = true
      const fetchImpl = createInProcessFetch(() => online)

      // 1. Enrol host through CLI
      const enrolToken = createEnrolmentToken('daemon-loop-host', 2)
      const enrolRes = await runEnrolCommand('https://guardian.local', enrolToken, { name: 'daemon-box-1', role: 'server' }, { dataDir, fetchImpl })
      expect(enrolRes.exitCode).toBe(0)

      // 2. Scan and quarantine two EICAR files and report them to Guardian
      const fileA = path.join(workDir, 'restore-me.com')
      const fileB = path.join(workDir, 'delete-me.com')
      fs.writeFileSync(fileA, EICAR_TEST_STRING)
      fs.writeFileSync(fileB, EICAR_TEST_STRING)

      const scanRes = await runScanCommand([fileA, fileB], { quarantine: true, report: true }, { dataDir, fetchImpl })
      expect(scanRes.exitCode).toBe(2)
      expect(fs.existsSync(fileA)).toBe(false)
      expect(fs.existsSync(fileB)).toBe(false)

      // Verify both quarantine items landed on the server
      const qListRes = await http.get('/api/operator/quarantine', { actingAs: operator })
      expect(qListRes.status).toBe(200)
      const qList = await qListRes.json() as { items: Array<{ id: number, originalPath: string, state: string }> }
      const itemA = qList.items.find(i => i.originalPath === fileA)!
      const itemB = qList.items.find(i => i.originalPath === fileB)!
      expect(itemA?.state).toBe('held')
      expect(itemB?.state).toBe('held')

      // 3. Operator queues restore (with signature override) for itemA and permanent delete for itemB
      const restoreReq = await http.post('/api/operator/quarantine/restore', {
        actingAs: operator,
        body: { ids: [itemA.id], confirmed: true, expectedCount: 1, overrideSignature: true, reason: 'False positive drill' },
      })
      expect(restoreReq.status).toBe(200)

      const deleteReq = await http.post('/api/operator/quarantine/delete', {
        actingAs: operator,
        body: { ids: [itemB.id], confirmed: true, expectedCount: 1, reason: 'Confirmed test payload' },
      })
      expect(deleteReq.status).toBe(200)

      // 4. Autonomous daemon tick picks up both commands, executes locally, and acks back to Guardian
      const agent = new GuardianDaemonAgent({
        dataDir,
        fetchImpl,
        spoolBaseBackoffMs: 0,
      })
      const tick = await agent.runTick()
      expect(tick.enrolled).toBe(true)
      expect(tick.heartbeatOk).toBe(true)
      expect(tick.commandsExecuted.length).toBe(2)
      expect(tick.commandsExecuted.every(c => c.status === 'completed')).toBe(true)

      // The daemon scans on command and schedule only, and says so.
      const hosts = await (await http.get('/api/operator/hosts', { actingAs: operator })).json() as { hosts: Array<{ name: string, protection: { realtime: boolean } }> }
      expect(hosts.hosts.find(h => h.name === 'daemon-box-1')?.protection.realtime).toBe(false)

      // File A was restored intact to disk; File B remains gone
      expect(fs.existsSync(fileA)).toBe(true)
      expect(fs.readFileSync(fileA, 'utf8')).toBe(EICAR_TEST_STRING)
      expect(fs.existsSync(fileB)).toBe(false)

      // Server quarantine states updated via host ack
      const qAfterRes = await http.get('/api/operator/quarantine', { actingAs: operator })
      const qAfter = await qAfterRes.json() as { items: Array<{ id: number, state: string }> }
      expect(qAfter.items.find(i => i.id === itemA.id)?.state).toBe('restored')
      expect(qAfter.items.find(i => i.id === itemB.id)?.state).toBe('deleted')

      // 5. Offline report spooling & zero-duplicate replay
      online = false
      const offlineFile = path.join(workDir, 'offline-eicar.com')
      fs.writeFileSync(offlineFile, EICAR_TEST_STRING)
      const offlineScan = await runScanCommand([offlineFile], { report: true }, { dataDir, fetchImpl })
      expect(offlineScan.exitCode).toBe(2)
      expect((offlineScan.data as { reported?: { spooled?: boolean } }).reported?.spooled).toBe(true)

      const spool = new ReportSpool(path.join(dataDir, 'spool'), { baseBackoffMs: 0 })
      expect(spool.stats().pending).toBe(1)

      // Tick while still offline records failed flush attempt without dropping the spooled file
      const offlineTick = await agent.runTick()
      expect(offlineTick.heartbeatOk).toBe(false)
      expect(offlineTick.spool.failed).toBe(1)
      expect(offlineTick.spool.remaining).toBe(1)

      // Server comes back online -> spool flushes cleanly with zero duplicates
      online = true
      const scansBefore = (db.selectFrom('scans').select(['id']).get() as unknown[]).length
      const recoveryTick = await agent.runTick()
      expect(recoveryTick.heartbeatOk).toBe(true)
      expect(recoveryTick.spool.flushed).toBe(1)
      expect(recoveryTick.spool.remaining).toBe(0)

      const scansAfterFirstFlush = (db.selectFrom('scans').select(['id']).get() as unknown[]).length
      expect(scansAfterFirstFlush).toBe(scansBefore + 1)

      // Re-spooling the identical scanKey and flushing again replays idempotently (0 duplicate rows)
      const reportCopy = offlineScan.data as any
      spool.enqueue({ kind: 'scans', scans: [reportCopy] }, reportCopy.scanKey)
      await agent.runTick()
      const scansAfterReplay = (db.selectFrom('scans').select(['id']).get() as unknown[]).length
      expect(scansAfterReplay).toBe(scansAfterFirstFlush)

      // 6. Graceful foreground daemon shutdown via AbortSignal
      const ac = new AbortController()
      setTimeout(() => ac.abort(), 80)
      const fgRes = await runDaemonCommand('start', { foreground: true, intervalMs: 50, signal: ac.signal }, { dataDir, fetchImpl })
      expect(fgRes.exitCode).toBe(0)
      expect((fgRes.data as { stoppedGracefully?: boolean }).stoppedGracefully).toBe(true)
      expect(fs.existsSync(path.join(dataDir, 'daemon.pid'))).toBe(false)

      await agent.stop()
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
  it('acknowledges a restore again after a lost ack instead of running it twice', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-daemon-ack-'))
    const dataDir = path.join(tmpDir, 'data')
    const workDir = path.join(tmpDir, 'work')
    fs.mkdirSync(workDir, { recursive: true })
    try {
      const inProcess = createInProcessFetch(() => true)
      let dropAcks = false
      let acksSent = 0
      const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input instanceof Request ? input.url : input)
        if (/\/api\/hosts\/commands\/\d+\/ack$/.test(url)) {
          acksSent++
          if (dropAcks)
            throw new Error('connection reset while acknowledging')
        }
        return inProcess(input, init)
      }) as unknown as typeof fetch

      const enrolRes = await runEnrolCommand('https://guardian.local', createEnrolmentToken('daemon-ack-host', 2), { name: 'daemon-ack-box', role: 'server' }, { dataDir, fetchImpl })
      expect(enrolRes.exitCode).toBe(0)
      const file = path.join(workDir, 'restore-once.com')
      fs.writeFileSync(file, EICAR_TEST_STRING)
      expect((await runScanCommand([file], { quarantine: true, report: true }, { dataDir, fetchImpl })).exitCode).toBe(2)

      const qList = await (await http.get('/api/operator/quarantine', { actingAs: operator })).json() as { items: Array<{ id: number, originalPath: string }> }
      const item = qList.items.find(i => i.originalPath === file)!
      expect((await http.post('/api/operator/quarantine/restore', {
        actingAs: operator,
        body: { ids: [item.id], confirmed: true, expectedCount: 1, overrideSignature: true, reason: 'Lost ack drill' },
      })).status).toBe(200)

      const agent = new GuardianDaemonAgent({ dataDir, fetchImpl, spoolBaseBackoffMs: 0 })
      dropAcks = true
      const first = await agent.runTick()
      expect(first.commandsExecuted.map(c => c.status)).toEqual(['completed'])
      expect(first.error).toContain('connection reset')
      expect(fs.readFileSync(file, 'utf8')).toBe(EICAR_TEST_STRING)
      expect(fs.existsSync(path.join(dataDir, 'pending-acks.json'))).toBe(true)

      // The next tick sends the recorded outcome; the restore is not attempted again, which
      // would now fail because the file is back in place.
      dropAcks = false
      const acksBefore = acksSent
      const second = await agent.runTick()
      expect(second.error).toBeUndefined()
      expect(acksSent).toBe(acksBefore + 1)
      const after = await (await http.get('/api/operator/quarantine', { actingAs: operator })).json() as { items: Array<{ id: number, state: string }> }
      expect(after.items.find(i => i.id === item.id)?.state).toBe('restored')
      expect(JSON.parse(fs.readFileSync(path.join(dataDir, 'pending-acks.json'), 'utf8'))).toEqual({})
      await agent.stop()
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('reports a tick that cannot even start instead of throwing', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-daemon-corrupt-'))
    try {
      fs.writeFileSync(path.join(tmpDir, 'enrolment.json'), '{ not json')
      const agent = new GuardianDaemonAgent({ dataDir: tmpDir })
      const tick = await agent.runTick()
      expect(tick.heartbeatOk).toBe(false)
      expect(tick.error).toBeString()
      await agent.stop()
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
