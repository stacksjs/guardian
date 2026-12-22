import { HttpError } from '@stacksjs/error-handling'
import { response, route } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { EnrolmentUrlError, ZavToolError } from '../../packages/core/src/index'
import { DesktopAgentService, DesktopSettingsError } from './agent-service'

/**
 * Routes only the desktop app serves on 127.0.0.1 (P11.02).
 *
 * Consumed by the native AppKit sidebar window (`resources/native/Main.stx`) and the menu bar
 * tray popover (`resources/views/app/tray.stx`). Everything imported here is bundled cleanly
 * into the compiled app executable with no runtime `Bun.build` or `import.meta.dir` reads.
 */
const SMALL = 128 * 1024

let sharedAgent: DesktopAgentService | null = null

export function getDesktopAgent(): DesktopAgentService {
  if (!sharedAgent) {
    sharedAgent = new DesktopAgentService()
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

route.post('/api/desktop/scan/start', async (request: any) => {
  const body = await readJsonBody(request, SMALL).catch(() => ({})) as { paths?: string[], quarantine?: boolean }
  const report = await getDesktopAgent().runScan(Array.isArray(body.paths) ? body.paths : [], {
    quarantine: body.quarantine,
  })
  return response.json({ report })
}).parseBody(false)

route.get('/api/desktop/watch', () => {
  return response.json(getDesktopAgent().getWatchState())
})

route.post('/api/desktop/watch/toggle', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { enabled?: boolean }
  return response.json(getDesktopAgent().setRealtimeEnabled(Boolean(body.enabled)))
}).parseBody(false)

route.post('/api/desktop/watch/folders', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { folders?: string[] }
  return response.json(getDesktopAgent().setWatchedFolders(Array.isArray(body.folders) ? body.folders : []))
}).parseBody(false)

route.get('/api/desktop/quarantine', () => {
  return response.json({ items: getDesktopAgent().listQuarantine() })
})

route.post('/api/desktop/quarantine/restore', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { id?: string, overrideSignature?: boolean, reason?: string }
  const record = await getDesktopAgent().restoreQuarantine(String(body.id ?? ''), {
    overrideSignature: Boolean(body.overrideSignature),
    reason: body.reason,
  })
  return response.json({ record })
}).parseBody(false)

route.post('/api/desktop/quarantine/delete', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { id?: string, reason?: string }
  const record = getDesktopAgent().deleteQuarantine(String(body.id ?? ''), body.reason)
  return response.json({ record })
}).parseBody(false)

/** zav failing to run is a service problem the window shows, not a server error. */
async function zavResult<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run()
  }
  catch (err) {
    if (err instanceof ZavToolError)
      throw new HttpError(503, err.message)
    throw err
  }
}

route.post('/api/desktop/host-checks', async (request: any) => {
  const body = await readJsonBody(request, SMALL).catch(() => ({})) as { deep?: boolean }
  return response.json(await zavResult(() => getDesktopAgent().runHostChecks(Boolean(body.deep))))
}).parseBody(false)

route.post('/api/desktop/vulnerabilities', async () => {
  return response.json(await zavResult(() => getDesktopAgent().runVulnerabilitiesAudit()))
})

route.post('/api/desktop/updates/check', async () => {
  return response.json(await getDesktopAgent().checkUpdates())
})

route.get('/api/desktop/endpoint-security', async () => {
  return response.json(await getDesktopAgent().getEndpointSecurity())
})

route.post('/api/desktop/endpoint-security/activate', async () => {
  return response.json(await getDesktopAgent().activateEndpointSecurity())
})

route.post('/api/desktop/open-settings', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { target?: string }
  const target = body.target === 'full-disk-access' ? 'full-disk-access' : 'endpoint-security'
  return response.json(await getDesktopAgent().openSystemSettings(target))
}).parseBody(false)

route.get('/api/desktop/settings', async () => {
  return response.json(await getDesktopAgent().getSettings())
})

route.patch('/api/desktop/settings', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as Record<string, unknown>
  try {
    return response.json(await getDesktopAgent().updateSettings(body))
  }
  catch (err) {
    if (err instanceof DesktopSettingsError)
      throw new HttpError(422, err.message)
    throw err
  }
}).parseBody(false)

route.post('/api/desktop/enrol', async (request: any) => {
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
}).parseBody(false)
