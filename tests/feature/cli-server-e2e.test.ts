import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { runEnrolCommand, runScanCommand } from '../../packages/cli/src/index'
import { EICAR_SIGNATURE, EICAR_TEST_STRING } from '../../packages/core/src/index'
import { freshDatabase } from '../support/database'

describe('CLI to Guardian server end-to-end (P10.16)', () => {
  const role = config.auth?.adminRole === false ? null : { name: config.auth?.adminRole?.name ?? 'admin', guard: config.auth?.adminRole?.guard ?? 'web' }
  let operator: { id: number }
  let tmpDir: string

  beforeAll(async () => {
    // First, so the cleanup below has it even when the rest of the setup fails.
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-e2e-'))
    await freshDatabase()
    operator = await User.create({ name: 'E2E Operator', email: 'e2e-ops@example.com', password: 'Correct-horse-9-battery' }) as { id: number }
    if (role) {
      if (!await findRole(role.name, role.guard))
        await createRole(role.name, role.guard)
      await assignRole(operator.id, role.name, role.guard)
    }
  })

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  })

  it('enrols via CLI, scans EICAR with quarantine and --report, and shows the detection in operator APIs', async () => {
    const dataDir = path.join(tmpDir, 'cli-data')
    const scanDir = path.join(tmpDir, 'samples')
    fs.mkdirSync(scanDir, { recursive: true })
    const eicarPath = path.join(scanDir, 'eicar-e2e.com')
    fs.writeFileSync(eicarPath, EICAR_TEST_STRING, 'ascii')

    // Bridge fetch calls directly into Stacks' in-process HTTP test harness
    const localFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input))
      const method = (init?.method ?? 'GET').toUpperCase()
      const headers: Record<string, string> = {}
      if (init?.headers) {
        const auth = new Headers(init.headers).get('authorization')
        if (auth)
          headers.Authorization = auth
      }
      const rawBody = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined
      const res = method === 'POST'
        ? await http.post(url.pathname + url.search, { headers, body: rawBody })
        : await http.get(url.pathname + url.search, { headers })
      const bodyText = typeof res.text === 'function' ? await res.text() : JSON.stringify(await res.json())
      return new Response(bodyText, {
        status: res.status,
        headers: { 'Content-Type': 'application/json' },
      })
    }) as typeof fetch

    // 1. Operator mints enrolment token
    const mintRes = await http.post('/api/hosts/enrolment-tokens', {
      actingAs: operator,
      body: { label: 'e2e-cli-host' },
    })
    expect(mintRes.status).toBe(201)
    const { token } = await mintRes.json<{ token: string }>()

    // 2. CLI enrols against the Guardian server
    const enrolRes = await runEnrolCommand('https://guardian.local', token, {
      json: true,
      name: 'e2e-cli-host-01',
      role: 'server',
    }, { dataDir, fetchImpl: localFetch })
    if (enrolRes.exitCode !== 0)
      throw new Error(`enrol failed: ${enrolRes.humanText}`)
    expect(enrolRes.exitCode).toBe(0)

    // 3. CLI scans fixture, quarantines EICAR, and reports to the server
    const scanRes = await runScanCommand([scanDir], {
      json: true,
      quarantine: true,
      report: true,
    }, { dataDir, fetchImpl: localFetch })
    expect(scanRes.exitCode).toBe(2)
    expect(scanRes.data.reported?.created).toBe(1)
    expect(fs.existsSync(eicarPath)).toBe(false)

    // 4. Operator dashboard APIs reflect the host, detection, and quarantine item
    const detRes = await http.get('/api/operator/detections?signature=Eicar-Test-Signature', { actingAs: operator })
    expect(detRes.status).toBe(200)
    const detBody = await detRes.json<{ items: Array<{ hostName: string, signature: string }> }>()
    expect(detBody.items.some(i => i.hostName === 'e2e-cli-host-01' && i.signature === EICAR_SIGNATURE)).toBe(true)

    const qRes = await http.get('/api/operator/quarantine', { actingAs: operator })
    expect(qRes.status).toBe(200)
    const qBody = await qRes.json<{ items: Array<{ hostName: string, state: string }> }>()
    expect(qBody.items.some(i => i.hostName === 'e2e-cli-host-01' && i.state === 'held')).toBe(true)
  })
})
