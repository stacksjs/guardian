import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { desktopResource } from '@stacksjs/desktop-build/agent-launcher'
import { HttpError } from '@stacksjs/error-handling'
import { response, route } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { EngineUnavailableError, EnrolmentUrlError, isCompiledExecutable, ZavToolError } from '../../packages/core/src/index'
import { DesktopAgentService, DesktopSettingsError } from './agent-service'
import { databaseLocations, ENGINE_RESOURCE, useBundledEngine } from './bundle'

/**
 * Routes only the desktop app serves on 127.0.0.1 (P11.02).
 *
 * Consumed by the native AppKit sidebar window (`resources/native/Main.stx`) and the menu bar
 * popover (`resources/native/Tray.stx`). Everything imported here is bundled cleanly
 * into the compiled app executable with no runtime `Bun.build` or `import.meta.dir` reads.
 */
const SMALL = 128 * 1024

type AgentRouteHandler = (request: any) => Response | Promise<Response>

/**
 * The routes that change something. They ask for no CSRF token: the framework's agent already
 * refuses every request without this launch's session cookie, which is HttpOnly and which only the
 * app's own window process is given, so no web page can send one (`startDesktopAgent` in
 * `@stacksjs/desktop-build`). Each handler reads its own body, within a limit.
 */
function post(path: string, handler: AgentRouteHandler): void {
  route.post(path, handler).parseBody(false).skipCsrf()
}

function patch(path: string, handler: AgentRouteHandler): void {
  route.patch(path, handler).parseBody(false).skipCsrf()
}

/** The app's folder in Application Support, as the framework's launcher names it. */
function desktopDataDir(): string {
  return process.env.STACKS_DESKTOP_DATA_DIR ?? path.join(os.homedir(), 'Library', 'Application Support', 'Guardian')
}

/**
 * What `run` answers, with an engine or zav command that cannot run told to the window as a 409:
 * the user can act on it, and the router keeps the reason of a 5xx to its own log.
 */
async function explained<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run()
  }
  catch (err) {
    if (err instanceof EngineUnavailableError || err instanceof ZavToolError)
      throw new HttpError(409, err.message)
    throw err
  }
}

let sharedAgent: DesktopAgentService | null = null

export function getDesktopAgent(): DesktopAgentService {
  if (!sharedAgent) {
    if (isCompiledExecutable())
      useBundledEngine(process.env, desktopResource(ENGINE_RESOURCE))
    const dataDir = desktopDataDir()
    sharedAgent = new DesktopAgentService({ dataDir, databaseLocations: databaseLocations(dataDir) })
    void sharedAgent.start()
  }
  return sharedAgent
}

route.get('/api/desktop/status', async () => {
  return response.json(await getDesktopAgent().getStatus())
})

route.get('/api/desktop/scan/progress', () => {
  return response.json(getDesktopAgent().getScanProgress())
})

route.get('/api/desktop/scans', () => {
  return response.json({ scans: getDesktopAgent().getScans() })
})

post('/api/desktop/scan/start', async (request) => {
  const body = await readJsonBody(request, SMALL).catch(() => ({})) as { paths?: string[], quarantine?: boolean }
  const report = await explained(() => getDesktopAgent().runScan(Array.isArray(body.paths) ? body.paths : [], {
    quarantine: body.quarantine,
  }))
  return response.json({ report })
})

route.get('/api/desktop/watch', () => {
  return response.json(getDesktopAgent().getWatchState())
})

post('/api/desktop/watch/toggle', async (request) => {
  const body = await readJsonBody(request, SMALL) as { enabled?: boolean }
  return response.json(getDesktopAgent().setRealtimeEnabled(Boolean(body.enabled)))
})

post('/api/desktop/watch/folders', async (request) => {
  const body = await readJsonBody(request, SMALL) as { folders?: string[] }
  return response.json(getDesktopAgent().setWatchedFolders(Array.isArray(body.folders) ? body.folders : []))
})

route.get('/api/desktop/quarantine', () => {
  return response.json({ items: getDesktopAgent().listQuarantine() })
})

post('/api/desktop/quarantine/restore', async (request) => {
  const body = await readJsonBody(request, SMALL) as { id?: string, overrideSignature?: boolean, reason?: string }
  const record = await getDesktopAgent().restoreQuarantine(String(body.id ?? ''), {
    overrideSignature: Boolean(body.overrideSignature),
    reason: body.reason,
  })
  return response.json({ record })
})

post('/api/desktop/quarantine/delete', async (request) => {
  const body = await readJsonBody(request, SMALL) as { id?: string, reason?: string }
  const record = getDesktopAgent().deleteQuarantine(String(body.id ?? ''), body.reason)
  return response.json({ record })
})

post('/api/desktop/host-checks', async (request) => {
  const body = await readJsonBody(request, SMALL).catch(() => ({})) as { deep?: boolean }
  return response.json(await explained(() => getDesktopAgent().runHostChecks(Boolean(body.deep))))
})

post('/api/desktop/vulnerabilities', async () => {
  return response.json(await explained(() => getDesktopAgent().runVulnerabilitiesAudit()))
})

post('/api/desktop/updates/check', async () => {
  return response.json(await getDesktopAgent().checkUpdates())
})

route.get('/api/desktop/endpoint-security', async () => {
  return response.json(await getDesktopAgent().getEndpointSecurity())
})

post('/api/desktop/endpoint-security/activate', async () => {
  return response.json(await getDesktopAgent().activateEndpointSecurity())
})

post('/api/desktop/open-settings', async (request) => {
  const body = await readJsonBody(request, SMALL) as { target?: string }
  const target = body.target === 'full-disk-access' ? 'full-disk-access' : 'endpoint-security'
  return response.json(await getDesktopAgent().openSystemSettings(target))
})

route.get('/api/desktop/settings', async () => {
  return response.json(await getDesktopAgent().getSettings())
})

patch('/api/desktop/settings', async (request) => {
  const body = await readJsonBody(request, SMALL) as Record<string, unknown>
  try {
    return response.json(await getDesktopAgent().updateSettings(body))
  }
  catch (err) {
    if (err instanceof DesktopSettingsError)
      throw new HttpError(422, err.message)
    throw err
  }
})

post('/api/desktop/enrol', async (request) => {
  const body = await readJsonBody(request, SMALL) as { serverUrl?: string, token?: string, hostName?: string }
  try {
    return response.json(await getDesktopAgent().enrolWithServer(
      String(body.serverUrl ?? ''),
      String(body.token ?? ''),
      body.hostName,
    ))
  }
  catch (err) {
    if (err instanceof EnrolmentUrlError)
      throw new HttpError(422, err.message)
    throw err
  }
})
