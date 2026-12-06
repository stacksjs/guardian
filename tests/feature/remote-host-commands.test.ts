import { beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { EICAR_TEST_STRING } from '../../packages/core/src'
import { runEnrolCommand } from '../../packages/cli/src/commands'
import { GuardianDaemonAgent } from '../../packages/cli/src/daemon-loop'
import { createEnrolmentToken } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

function createInProcessFetch(): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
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
    throw new Error(`Unsupported method ${method}`)
  }) as unknown as typeof fetch
}

describe.skipIf(onPostgres)('remote host operations (scan_now, feed_update, policy_sync) and command history (#60)', () => {
  let operator: { id: number }
  let viewer: { id: number }

  beforeAll(async () => {
    await freshDatabase()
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

    try {
      const fetchImpl = createInProcessFetch()
      const token = createEnrolmentToken('remote-cmd-host', 2)
      const enrolRes = await runEnrolCommand('http://guardian.local', token, { name: 'remote-box-1', role: 'server' }, { dataDir, fetchImpl })
      expect(enrolRes.exitCode).toBe(0)
      const hostId = (enrolRes.data as { hostId: number }).hostId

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
      expect(fs.existsSync(path.join(dataDir, 'policy.json'))).toBe(true)
      await agent.stop()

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
})
