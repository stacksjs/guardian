import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { serverResponse } from '@stacksjs/router'
import { http } from '@stacksjs/testing'
import { EICAR_TEST_STRING, ReportSpool } from '../../packages/core/src'
import { signingKeyFromSeed } from '../../packages/core/src/feeds/format'
import { runEnrolCommand, runUpdateCommand } from '../../packages/cli/src/commands'
import { GuardianDaemonAgent } from '../../packages/cli/src/daemon-loop'
import { feedInstallPath } from '../../packages/cli/src/feeds'
import { FEED_DIR_ENV, publishFeed, SIGNING_KEY_ENV } from '../../app/Guardian/feed'
import { createEnrolmentToken } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'
import { ruleBundle } from '../support/feed-artifacts'

const onPostgres = config.database?.default === 'postgres'

/**
 * The agent's own HTTP stack, answered in process by the real server entry point: the host
 * middleware, rate limits and handlers all run, and the agent gets a real Response with a
 * streamed body, exactly as fetch would give it.
 */
function createInProcessFetch(): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url)
    return serverResponse(new Request(`http://localhost${url.pathname}${url.search}`, {
      method: init?.method ?? 'GET',
      headers: init?.headers,
      body: init?.body,
    }))
  }) as unknown as typeof fetch
}

describe.skipIf(onPostgres)('remote host operations (scan_now, feed_update, policy_sync) and command history (#60)', () => {
  let operator: { id: number }
  let viewer: { id: number }
  const feedWork = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-remote-feed-'))
  const seed = randomBytes(32)
  const feedKey = signingKeyFromSeed(seed)
  const savedEnv = { key: process.env[SIGNING_KEY_ENV], dir: process.env[FEED_DIR_ENV] }
  let publishedRules: Buffer = Buffer.alloc(0)

  afterAll(() => {
    for (const [name, value] of [[SIGNING_KEY_ENV, savedEnv.key], [FEED_DIR_ENV, savedEnv.dir]] as const) {
      if (value === undefined)
        delete process.env[name]
      else
        process.env[name] = value
    }
    fs.rmSync(feedWork, { recursive: true, force: true })
  })

  beforeAll(async () => {
    fs.writeFileSync(path.join(feedWork, 'seed'), seed, { mode: 0o600 })
    process.env[SIGNING_KEY_ENV] = path.join(feedWork, 'seed')
    process.env[FEED_DIR_ENV] = path.join(feedWork, 'feeds')
    await freshDatabase()
    publishedRules = ruleBundle({ version: 3, key: feedKey })
    const rulesFile = path.join(feedWork, 'rules-3.zavrules')
    fs.writeFileSync(rulesFile, publishedRules)
    publishFeed({ kind: 'rules', file: rulesFile, sources: ['guardian'] })
    operator = await User.create({ name: 'Cmd Operator', email: 'cmd-op@example.test', password: 'password-for-cmds' }) as { id: number }
    viewer = await User.create({ name: 'Cmd Viewer', email: 'cmd-view@example.test', password: 'password-for-cmds' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('admin', guard))
      await createRole('admin', guard)
    if (!await findRole('viewer', guard))
      await createRole('viewer', guard)
    await assignRole(operator.id, 'admin', guard)
    await assignRole(viewer.id, 'viewer', guard)
  })

  it('queues scan_now, policy_sync, and feed_update via operator API, executes them on the daemon, and exposes command history', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-remote-cmd-'))
    const dataDir = path.join(tmpDir, 'data')
    const scanDir = path.join(tmpDir, 'target')
    fs.mkdirSync(scanDir, { recursive: true })
    fs.writeFileSync(path.join(scanDir, 'eicar.com'), EICAR_TEST_STRING)
    // A folder the host's own policy excludes: scan_now must skip it, and policy_sync keep it.
    fs.mkdirSync(path.join(scanDir, 'build-cache'), { recursive: true })
    fs.writeFileSync(path.join(scanDir, 'build-cache', 'eicar.com'), EICAR_TEST_STRING)

    try {
      const fetchImpl = createInProcessFetch()
      const token = createEnrolmentToken('remote-cmd-host', 2)
      const enrolRes = await runEnrolCommand('https://guardian.local', token, { name: 'remote-box-1', role: 'server' }, { dataDir, fetchImpl })
      expect(enrolRes.exitCode).toBe(0)
      const hostId = (enrolRes.data as { hostId: number }).hostId
      fs.writeFileSync(path.join(dataDir, 'policy.local.json'), JSON.stringify({ name: 'host-local', exclusions: ['**/build-cache/**'] }))

      // Viewer cannot queue commands (403)
      const viewerQueue = await http.post(`/api/operator/hosts/${hostId}/commands`, {
        actingAs: viewer,
        body: { kind: 'policy_sync' },
      })
      expect(viewerQueue.status).toBe(403)

      // scan_now without paths fails validation (422)
      const badScan = await http.post(`/api/operator/hosts/${hostId}/commands`, {
        actingAs: operator,
        body: { kind: 'scan_now', payload: {} },
      })
      expect(badScan.status).toBe(422)

      // Queue scan_now, policy_sync, and feed_update as operator
      const c1 = await http.post(`/api/operator/hosts/${hostId}/commands`, {
        actingAs: operator,
        body: { kind: 'scan_now', payload: { paths: [scanDir] }, reason: 'Incident response scan' },
      })
      expect(c1.status).toBe(201)

      const c2 = await http.post(`/api/operator/hosts/${hostId}/commands`, {
        actingAs: operator,
        body: { kind: 'policy_sync', reason: 'Sync updated exclusions' },
      })
      expect(c2.status).toBe(201)

      const c3 = await http.post(`/api/operator/hosts/${hostId}/commands`, {
        actingAs: operator,
        body: { kind: 'feed_update', reason: 'Force feed refresh' },
      })
      expect(c3.status).toBe(201)

      // Execute all 3 queued commands through GuardianDaemonAgent
      const agent = new GuardianDaemonAgent({ dataDir, fetchImpl, spoolBaseBackoffMs: 0 })
      const tick = await agent.runTick()
      expect(tick.commandsExecuted.length).toBe(3)
      expect(tick.commandsExecuted.every(c => c.status === 'completed')).toBe(true)
      const synced = JSON.parse(fs.readFileSync(path.join(dataDir, 'policy.json'), 'utf8')) as { exclusions: string[] }
      expect(synced.exclusions).toContain('**/build-cache/**')
      expect(JSON.parse(fs.readFileSync(path.join(dataDir, 'policy.local.json'), 'utf8')).name).toBe('host-local')
      await agent.stop()

      // feed_update installed the signed rules bundle and found no CVE index published yet.
      const feedRun = tick.commandsExecuted.find(c => c.kind === 'feed_update')!
      expect(feedRun.result.results).toEqual([
        { kind: 'rules', status: 'updated', version: 3, sha256: expect.any(String) },
        { kind: 'cve', status: 'unpublished' },
      ])
      expect(fs.readFileSync(feedInstallPath(path.join(dataDir, 'feeds'), 'rules')).equals(publishedRules)).toBe(true)

      // The CLI goes through the same verified updater.
      const cliUpdate = await runUpdateCommand({ kind: 'rules' }, { dataDir, fetchImpl })
      expect(cliUpdate.exitCode).toBe(0)
      expect((cliUpdate.data as { results: Array<{ status: string }> }).results[0]?.status).toBe('current')

      // Viewer can inspect command history and see all 3 completed with structured results
      const histRes = await http.get(`/api/operator/hosts/${hostId}/commands`, { actingAs: viewer })
      expect(histRes.status).toBe(200)
      const hist = await histRes.json() as { commands: Array<{ kind: string, status: string, result: Record<string, unknown> | null }> }
      expect(hist.commands.length).toBe(3)
      expect(hist.commands.every(c => c.status === 'completed')).toBe(true)
      const scanCmd = hist.commands.find(c => c.kind === 'scan_now')
      expect(scanCmd?.result?.infected).toBe(1)
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('fails a scan_now whose report the server refuses, instead of queueing it to send forever', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-remote-scan-refused-'))
    const dataDir = path.join(tmpDir, 'data')
    const scanDir = path.join(tmpDir, 'target')
    fs.mkdirSync(scanDir, { recursive: true })
    fs.writeFileSync(path.join(scanDir, 'eicar.com'), EICAR_TEST_STRING)
    try {
      const inProcess = createInProcessFetch()
      // The server itself, except that it refuses scan reports as invalid.
      const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => String(input).endsWith('/api/ingest/scans')
        ? new Response(JSON.stringify({ error: 'scans[0] is not valid' }), { status: 422, headers: { 'Content-Type': 'application/json' } })
        : inProcess(input, init)) as unknown as typeof fetch
      const enrolRes = await runEnrolCommand('https://guardian.local', createEnrolmentToken('remote-scan-refused', 2), { name: 'remote-box-3', role: 'server' }, { dataDir, fetchImpl })
      const hostId = (enrolRes.data as { hostId: number }).hostId
      const queued = await http.post(`/api/operator/hosts/${hostId}/commands`, {
        actingAs: operator,
        body: { kind: 'scan_now', payload: { paths: [scanDir] }, reason: 'Check the upload folder' },
      })
      expect(queued.status).toBe(201)

      const agent = new GuardianDaemonAgent({ dataDir, fetchImpl, spoolBaseBackoffMs: 0 })
      const tick = await agent.runTick()
      await agent.stop()
      const run = tick.commandsExecuted.find(c => c.kind === 'scan_now')!
      expect(run.status).toBe('failed')
      expect(String(run.result.error)).toBe('The server refused the scan report: scans[0] is not valid')
      expect(new ReportSpool(path.join(dataDir, 'spool')).stats().pending).toBe(0)
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('refuses a feed that does not verify against the key pinned at enrolment and reports the command as failed', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-remote-feed-refuse-'))
    const dataDir = path.join(tmpDir, 'data')
    try {
      const fetchImpl = createInProcessFetch()
      const enrolRes = await runEnrolCommand('https://guardian.local', createEnrolmentToken('remote-feed-refuse', 2), { name: 'remote-box-2', role: 'server' }, { dataDir, fetchImpl })
      expect(enrolRes.exitCode).toBe(0)
      const hostId = (enrolRes.data as { hostId: number }).hostId

      // Pin some other key, as a host enrolled against a different server would have.
      const enrolmentFile = path.join(dataDir, 'enrolment.json')
      const enrolment = JSON.parse(fs.readFileSync(enrolmentFile, 'utf8')) as Record<string, unknown>
      const other = signingKeyFromSeed(randomBytes(32))
      fs.writeFileSync(enrolmentFile, JSON.stringify({ ...enrolment, feedKey: { algorithm: 'ed25519', keyId: other.keyId, publicKey: other.publicKey.toString('hex') } }))

      const queued = await http.post(`/api/operator/hosts/${hostId}/commands`, {
        actingAs: operator,
        body: { kind: 'feed_update', payload: { kind: 'rules' }, reason: 'Refresh rules' },
      })
      expect(queued.status).toBe(201)

      const agent = new GuardianDaemonAgent({ dataDir, fetchImpl, spoolBaseBackoffMs: 0 })
      const tick = await agent.runTick()
      await agent.stop()
      const run = tick.commandsExecuted.find(c => c.kind === 'feed_update')!
      expect(run.status).toBe('failed')
      expect(String(run.result.error)).toContain('rules:')
      expect(fs.existsSync(feedInstallPath(path.join(dataDir, 'feeds'), 'rules'))).toBe(false)

      // Without any pinned key the CLI refuses too, and says how to fix it.
      fs.writeFileSync(enrolmentFile, JSON.stringify({ ...enrolment, feedKey: null }))
      const cliUpdate = await runUpdateCommand({ kind: 'rules' }, { dataDir, fetchImpl })
      expect(cliUpdate.exitCode).toBe(4)
      expect(cliUpdate.humanText).toContain('Re-enrol the host')
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
