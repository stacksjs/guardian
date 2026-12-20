/* eslint-disable ts/no-top-level-await, no-console */
/**
 * Guardian desktop launcher (P11.01).
 *
 * Single executable serving two roles (following SystemCleaner's launcher pattern to avoid
 * duplicating the Bun runtime):
 *   - `Guardian agent`: runs the loopback DesktopAgent HTTP server and FSEvents watcher.
 *   - `Guardian`: starts the agent on a remembered loopback port, waits for `/api/desktop/status`,
 *     launches the Craft window + menu bar tray popover, and keeps the agent alive in the tray
 *     until the user quits.
 */
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { DesktopAgentService } from './agent-service'
import { type DesktopPlatform, bundleLayout, dataDir, runtimeSupports, windowArgs } from './bundle'

const APP_NAME = 'Guardian'
const STARTUP_TIMEOUT_MS = 15_000

async function runBundledAgent(): Promise<void> {
  const port = Number(process.env.GUARDIAN_AGENT_PORT ?? 0)
  const agent = new DesktopAgentService({
    dataDir: process.env.GUARDIAN_DATA_DIR,
  })
  await agent.start()

  const server = Bun.serve({
    hostname: '127.0.0.1',
    port,
    async fetch(req) {
      const url = new URL(req.url)
      try {
        if (url.pathname === '/api/desktop/status')
          return Response.json(await agent.getStatus())
        if (url.pathname === '/api/desktop/scan/progress')
          return Response.json(agent.getScanProgress())
        if (url.pathname === '/api/desktop/scans')
          return Response.json({ scans: agent.getScans() })
        if (url.pathname === '/api/desktop/scan/start' && req.method === 'POST') {
          const body = await req.json().catch(() => ({})) as { paths?: string[], quarantine?: boolean }
          return Response.json({ report: await agent.runScan(body.paths ?? [], { quarantine: body.quarantine }) })
        }
        if (url.pathname === '/api/desktop/watch')
          return Response.json(agent.getWatchState())
        if (url.pathname === '/api/desktop/watch/toggle' && req.method === 'POST') {
          const body = await req.json() as { enabled?: boolean }
          return Response.json(agent.setRealtimeEnabled(Boolean(body.enabled)))
        }
        if (url.pathname === '/api/desktop/quarantine')
          return Response.json({ items: agent.listQuarantine() })
        if (url.pathname === '/api/desktop/host-checks' && req.method === 'POST')
          return Response.json(await agent.runHostChecks())
        if (url.pathname === '/api/desktop/vulnerabilities' && req.method === 'POST')
          return Response.json(await agent.runVulnerabilitiesAudit())
        if (url.pathname === '/api/desktop/updates/check' && req.method === 'POST')
          return Response.json(await agent.checkUpdates())
        if (url.pathname === '/api/desktop/endpoint-security' && req.method === 'GET')
          return Response.json(agent.getEndpointSecurity())
        if (url.pathname === '/api/desktop/endpoint-security/activate' && req.method === 'POST')
          return Response.json(await agent.activateEndpointSecurity())
        if (url.pathname === '/api/desktop/open-settings' && req.method === 'POST') {
          const body = await req.json().catch(() => ({})) as { target?: string }
          return Response.json(agent.openSystemSettings(body.target === 'full-disk-access' ? 'full-disk-access' : 'endpoint-security'))
        }
        if (url.pathname === '/api/desktop/settings' && req.method === 'GET')
          return Response.json(agent.getSettings())
        if (url.pathname === '/api/desktop/settings' && req.method === 'PATCH')
          return Response.json(agent.updateSettings(await req.json() as Record<string, unknown>))
        return Response.json({ error: 'Not found' }, { status: 404 })
      }
      catch (err) {
        return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 422 })
      }
    },
  })

  console.log(`GUARDIAN_AGENT_PORT=${server.port}`)
  const shutdown = async () => {
    server.stop(true)
    await agent.stop()
    process.exit(0)
  }
  process.on('SIGTERM', () => { void shutdown() })
  process.on('SIGINT', () => { void shutdown() })
}

if (import.meta.main) {
  if (process.argv[2] === 'agent') {
    await runBundledAgent()
    await new Promise(() => {})
  }

  const platform: DesktopPlatform = process.platform === 'darwin' || process.platform === 'win32' ? process.platform : 'linux'
  const layout = bundleLayout(process.execPath, platform)
  const appDataDir = dataDir(platform, APP_NAME, os.homedir(), process.env)
  fs.mkdirSync(appDataDir, { recursive: true })
  const portFile = path.join(appDataDir, 'agent-port')
  const rememberedPort = fs.existsSync(portFile) ? Number(fs.readFileSync(portFile, 'utf8').trim()) : 0

  const agentProc = Bun.spawn([process.execPath, 'agent'], {
    env: {
      ...process.env,
      GUARDIAN_DATA_DIR: appDataDir,
      GUARDIAN_AGENT_PORT: String(Number.isInteger(rememberedPort) && rememberedPort > 0 ? rememberedPort : 0),
    },
    stdout: 'pipe',
    stderr: 'inherit',
  })

  let boundPort = rememberedPort
  const deadline = Date.now() + STARTUP_TIMEOUT_MS
  const reader = agentProc.stdout.getReader()
  const decoder = new TextDecoder()
  let buf = ''
  while (Date.now() < deadline) {
    const chunk = await reader.read()
    if (chunk.done)
      break
    buf += decoder.decode(chunk.value)
    const match = /GUARDIAN_AGENT_PORT=(\d+)/.exec(buf)
    if (match) {
      boundPort = Number(match[1])
      break
    }
  }
  reader.releaseLock()

  if (!boundPort) {
    agentProc.kill('SIGTERM')
    console.error(`[${APP_NAME}] Agent server did not report a port within ${STARTUP_TIMEOUT_MS}ms.`)
    process.exit(1)
  }
  fs.writeFileSync(portFile, `${boundPort}\n`, { mode: 0o600 })

  const baseUrl = `http://127.0.0.1:${boundPort}`
  const args = windowArgs({
    url: `${baseUrl}/dashboard`,
    trayUrl: `${baseUrl}/app/tray`,
    title: APP_NAME,
    width: 1120,
    height: 740,
    supportsSystemTray: runtimeSupports(layout.craftBinary, '--system-tray'),
    supportsTrayPopover: runtimeSupports(layout.craftBinary, '--tray-popover'),
  })

  const craftProc = Bun.spawn([layout.craftBinary, ...args], {
    stdout: 'inherit',
    stderr: 'inherit',
  })
  const exitCode = await craftProc.exited
  agentProc.kill('SIGTERM')
  process.exit(exitCode)
}
