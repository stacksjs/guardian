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
import { type DesktopPlatform, agentEngineEnv, bundleLayout, dataDir, runtimeSupports, windowArgs } from './bundle'
import { createLoopbackGuard } from './loopback-guard'
import { type Child, FORWARDED_SIGNALS, StartupError, readReadyLine, serveOnRememberedPort, stopChildren, stopChildrenOnSignal, whenOrphaned } from './supervisor'
import { SYSEXT_COMMAND, runSysextCommand } from './system-extension'

const APP_NAME = 'Guardian'
const STARTUP_TIMEOUT_MS = 15_000
/** The agent's one stdout line for the launcher: its port and the window's single-use launch URLs. */
const READY_PREFIX = 'GUARDIAN_AGENT_READY '

export interface AgentHandshake {
  port: number
  windowUrl: string
  trayUrl: string
}

export function parseAgentHandshake(line: string): AgentHandshake | null {
  if (!line.startsWith(READY_PREFIX))
    return null
  try {
    const value = JSON.parse(line.slice(READY_PREFIX.length)) as Partial<AgentHandshake>
    if (!Number.isInteger(value.port) || (value.port as number) <= 0 || typeof value.windowUrl !== 'string' || typeof value.trayUrl !== 'string')
      return null
    return { port: value.port as number, windowUrl: value.windowUrl, trayUrl: value.trayUrl }
  }
  catch {
    return null
  }
}

async function runBundledAgent(): Promise<void> {
  const port = Number(process.env.GUARDIAN_AGENT_PORT ?? 0)
  const agent = new DesktopAgentService({
    dataDir: process.env.GUARDIAN_DATA_DIR,
  })
  await agent.start()

  let boundPort = 0
  const guard = createLoopbackGuard({ port: () => boundPort })

  // The remembered port keeps the window's origin stable; another program may hold it by now.
  const server = serveOnRememberedPort(listenPort => Bun.serve({
    hostname: '127.0.0.1',
    port: listenPort,
    async fetch(req) {
      const denied = guard.check(req)
      if (denied)
        return denied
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
          return Response.json(await agent.getEndpointSecurity())
        if (url.pathname === '/api/desktop/endpoint-security/activate' && req.method === 'POST')
          return Response.json(await agent.activateEndpointSecurity())
        if (url.pathname === '/api/desktop/open-settings' && req.method === 'POST') {
          const body = await req.json().catch(() => ({})) as { target?: string }
          return Response.json(await agent.openSystemSettings(body.target === 'full-disk-access' ? 'full-disk-access' : 'endpoint-security'))
        }
        if (url.pathname === '/api/desktop/settings' && req.method === 'GET')
          return Response.json(await agent.getSettings())
        if (url.pathname === '/api/desktop/settings' && req.method === 'PATCH')
          return Response.json(await agent.updateSettings(await req.json() as Record<string, unknown>))
        return Response.json({ error: 'Not found' }, { status: 404 })
      }
      catch (err) {
        return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 422 })
      }
    },
  }), port)

  boundPort = server.port ?? 0
  const handshake: AgentHandshake = {
    port: boundPort,
    windowUrl: guard.launchUrl(guard.mintLaunchToken(), '/dashboard'),
    trayUrl: guard.launchUrl(guard.mintLaunchToken(), '/app/tray'),
  }
  let stopping = false
  const shutdown = async () => {
    if (stopping)
      return
    stopping = true
    server.stop(true)
    await agent.stop()
    process.exit(0)
  }
  // Before the ready line: a supervisor may signal as soon as it reads it, and until a handler
  // is installed a signal still has its default action, which ends the agent without stopping it.
  for (const signal of FORWARDED_SIGNALS)
    process.on(signal, () => { void shutdown() })
  console.log(`${READY_PREFIX}${JSON.stringify(handshake)}`)
  const launcherPid = Number(process.env.GUARDIAN_LAUNCHER_PID ?? 0)
  if (Number.isInteger(launcherPid) && launcherPid > 0)
    whenOrphaned(launcherPid, () => { void shutdown() })
}

/** Run the role the arguments name. A build that compiles an entry of its own around this file calls it. */
export async function main(): Promise<void> {
  // `Guardian sysext activate|deactivate BUNDLE_ID`: the extension request has to come from the
  // app's main executable, the only code its provisioning profile covers (P11.09).
  if (process.argv[2] === SYSEXT_COMMAND)
    await runSysextCommand(process.argv.slice(3))

  if (process.argv[2] === 'agent') {
    await runBundledAgent()
    await new Promise(() => {})
  }

  const platform: DesktopPlatform = process.platform === 'darwin' || process.platform === 'win32' ? process.platform : 'linux'
  const layout = bundleLayout(process.execPath, platform)
  const appDataDir = dataDir(platform, APP_NAME, os.homedir(), process.env)
  fs.mkdirSync(appDataDir, { recursive: true, mode: 0o700 })
  const portFile = path.join(appDataDir, 'agent-port')
  const rememberedPort = fs.existsSync(portFile) ? Number(fs.readFileSync(portFile, 'utf8').trim()) : 0

  const agentProc = Bun.spawn([process.execPath, 'agent'], {
    env: {
      ...agentEngineEnv(process.env, layout, platform),
      GUARDIAN_DATA_DIR: appDataDir,
      GUARDIAN_LAUNCHER_PID: String(process.pid),
      GUARDIAN_AGENT_PORT: String(Number.isInteger(rememberedPort) && rememberedPort > 0 ? rememberedPort : 0),
    },
    stdout: 'pipe',
    stderr: 'inherit',
  })

  // From here on the agent and the window stop with the launcher, whatever stops it.
  const children: Child[] = [agentProc]
  stopChildrenOnSignal(() => children)

  let handshake: AgentHandshake
  try {
    handshake = await readReadyLine(agentProc.stdout, {
      parse: parseAgentHandshake,
      timeoutMs: STARTUP_TIMEOUT_MS,
      drain: chunk => process.stdout.write(chunk),
    })
  }
  catch (err) {
    await stopChildren(children)
    console.error(`[${APP_NAME}] ${err instanceof StartupError ? err.message : String(err)}`)
    process.exit(1)
  }
  fs.writeFileSync(portFile, `${handshake.port}\n`, { mode: 0o600 })

  const args = windowArgs({
    url: handshake.windowUrl,
    trayUrl: handshake.trayUrl,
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
  children.push(craftProc)
  // Either one ending ends the app: a window without its agent shows nothing, and an agent
  // without its window is a process nobody can reach.
  const first = await Promise.race([
    craftProc.exited.then(code => ({ who: 'window', code })),
    agentProc.exited.then(code => ({ who: 'agent', code })),
  ])
  if (first.who === 'agent')
    console.error(`[${APP_NAME}] The agent stopped (exit ${first.code}); closing the window.`)
  await stopChildren(children)
  process.exit(first.who === 'window' ? first.code : 1)
}

if (import.meta.main)
  await main()
