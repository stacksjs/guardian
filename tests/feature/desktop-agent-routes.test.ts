import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { type DesktopAgent, startDesktopAgent } from '@stacksjs/desktop-build/agent'
import { stacksAgentHandler } from '@stacksjs/desktop-build/agent-launcher'

let dataDir = ''
let agent: DesktopAgent
let cookie = ''
const before = process.env.STACKS_DESKTOP_DATA_DIR

// The framework's own agent and router over Guardian's routes, as the app runs them.
beforeAll(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-agent-routes-'))
  // Watches nothing: the default folders are the ones of whoever runs the tests.
  fs.writeFileSync(path.join(dataDir, 'desktop-settings.json'), JSON.stringify({ realtimeEnabled: false, watchedFolders: [] }))
  process.env.STACKS_DESKTOP_DATA_DIR = dataDir
  const handler = await stacksAgentHandler({ entry: () => import('../../app/Desktop/Agent'), appRoutes: false })
  agent = await startDesktopAgent({ handler })
  const session = await fetch(`${agent.url}/native/session`, { headers: { 'x-stacks-launch-token': agent.mintLaunchToken() } })
  cookie = session.headers.get('set-cookie')!.split(';')[0]!
}, 60_000)

afterAll(async () => {
  const { getDesktopAgent } = await import('../../app/Desktop/Agent')
  await getDesktopAgent().stop()
  agent.stop()
  if (before === undefined)
    delete process.env.STACKS_DESKTOP_DATA_DIR
  else
    process.env.STACKS_DESKTOP_DATA_DIR = before
  fs.rmSync(dataDir, { recursive: true, force: true })
})

const send = (method: string, url: string, body?: unknown, headers: Record<string, string> = { cookie }) =>
  fetch(`${agent.url}${url}`, { method, headers: { 'content-type': 'application/json', ...headers }, body: body === undefined ? undefined : JSON.stringify(body) })

describe('the desktop agent\'s routes', () => {
  it('take changes from the app\'s window, which sends the session cookie and no CSRF token', async () => {
    const changed = await send('PATCH', '/api/desktop/settings', { quarantineOnDetect: false })
    expect(changed.status).toBe(200)
    expect((await changed.json() as { settings: Record<string, unknown> }).settings.quarantineOnDetect).toBe(false)
    expect((await send('POST', '/api/desktop/updates/check')).status).toBe(200)
    expect((await send('POST', '/api/desktop/watch/folders', { folders: [] })).status).toBe(200)

    const sample = path.join(dataDir, 'clean.txt')
    fs.writeFileSync(sample, 'nothing here')
    const scan = await send('POST', '/api/desktop/scan/start', { paths: [sample] })
    expect((await scan.json() as { report: { files: number } }).report.files).toBe(1)
  })

  it('refuse the same changes from anything else on this Mac', async () => {
    for (const headers of [{}, { cookie: 'stacks_desktop=guess' }, { cookie, host: 'guardian.example.test' }] as Array<Record<string, string>>)
      expect((await send('PATCH', '/api/desktop/settings', { quarantineOnDetect: true }, headers)).status).toBe(403)
    const settings = await (await send('GET', '/api/desktop/settings')).json() as { settings: Record<string, unknown> }
    expect(settings.settings.quarantineOnDetect).toBe(false)
  })

  it('say what was wrong in `message`, which is what the window shows', async () => {
    const refused = await send('PATCH', '/api/desktop/settings', { malwareBazaarEnabled: true })
    expect(refused.status).toBe(422)
    expect(await refused.json()).toMatchObject({ message: expect.stringContaining('API key') })
  })

  it('say why nothing was scanned or checked, rather than that something unexpected happened', async () => {
    const saved = { bin: process.env.GUARDIAN_ZAV_BIN, db: process.env.GUARDIAN_ZAV_DB }
    process.env.GUARDIAN_ZAV_BIN = path.join(dataDir, 'no-zav')
    process.env.GUARDIAN_ZAV_DB = path.join(dataDir, 'broken.zavdb')
    fs.writeFileSync(process.env.GUARDIAN_ZAV_DB, 'not a database')
    try {
      const checks = await send('POST', '/api/desktop/host-checks')
      expect(checks.status).toBe(409)
      expect(await checks.json()).toMatchObject({ message: expect.stringContaining('is not installed') })

      expect(await (await send('POST', '/api/desktop/updates/check')).json()).toMatchObject({ status: 'no-database' })
      const scan = await send('POST', '/api/desktop/scan/start', { paths: [dataDir] })
      expect(scan.status).toBe(409)
      expect(await scan.json()).toMatchObject({ message: expect.stringMatching(/^Nothing was scanned: the (signature database|native zav engine)/) })
    }
    finally {
      for (const [name, value] of [['GUARDIAN_ZAV_BIN', saved.bin], ['GUARDIAN_ZAV_DB', saved.db]] as const) {
        if (value === undefined)
          delete process.env[name]
        else
          process.env[name] = value
      }
    }
  })
})
