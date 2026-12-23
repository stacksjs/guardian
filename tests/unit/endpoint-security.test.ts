import { describe, expect, it, spyOn } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { DesktopAgentService } from '../../app/Desktop/agent-service'
import { plistXml, systemExtensionInfoPlist } from '../../app/Desktop/bundle'
import {
  type ActivationOutcome,
  ES_EXTENSION_ID,
  HelperEventReader,
  type HelperStatus,
  bundledExtensionPath,
  bundledExtensionVersion,
  describeEndpointSecurity,
  listSystemExtensions,
  querySystemExtension,
  parseActivationOutcome,
  parseSystemExtensionsList,
  readHelperStatus,
  requestActivation,
} from '../../app/Desktop/system-extension'

const HEADER = 'enabled\tactive\tteamID\tbundleID (version)\tname\t[state]'

function listing(...rows: string[]): string {
  return [`${rows.length} extension(s)`, '--- com.apple.system_extension.endpoint_security', HEADER, ...rows, ''].join('\n')
}

function row(enabled: boolean, active: boolean, version: string, state: string): string {
  return [enabled ? '*' : '', active ? '*' : '', 'TEAMID1234', `${ES_EXTENSION_ID} (${version})`, 'Guardian Endpoint Security Extension', `[${state}]`].join('\t')
}

function helper(overrides: Partial<HelperStatus> = {}): HelperStatus {
  return {
    state: 'running',
    detail: null,
    pid: 321,
    started_at: 1_000,
    updated_at: 10_000,
    auth_events: 40,
    allowed_cached: 37,
    denied: 1,
    deadline_fallbacks: 2,
    muted: 9,
    notify_events: 5,
    notify_infected: 0,
    ...overrides,
  }
}

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-es-'))
}

describe('an updated app', () => {
  /** An agent over an extension macOS runs as `installed`, until a request replaces it with 410. */
  const start = async (installed: string, outcome: ActivationOutcome) => {
    const dir = tmpDir()
    const statusFile = path.join(dir, 'status.json')
    fs.writeFileSync(statusFile, `${JSON.stringify(helper({ updated_at: Date.now() }))}\n`)
    let version = installed
    let requests = 0
    const agent = new DesktopAgentService({
      dataDir: path.join(dir, 'data'),
      watchedFolders: [],
      endpointSecurity: {
        statusFile,
        bundled: true,
        bundledVersion: '0.1.0/410',
        listExtensions: () => listing(row(true, true, version, 'activated enabled')),
        activate: async () => {
          requests++
          if (outcome.status === 'activated')
            version = '0.1.0/410'
          return outcome
        },
      },
    })
    await agent.start()
    await Bun.sleep(50)
    const es = await agent.getEndpointSecurity()
    await agent.stop()
    fs.rmSync(dir, { recursive: true, force: true })
    return { requests, version: es.extension.version, mode: es.mode, canUpdate: es.canUpdate }
  }

  it('has macOS replace the older extension it still runs', async () => {
    expect(await start('0.1.0/332', { status: 'activated' })).toEqual({ requests: 1, version: '0.1.0/410', mode: 'endpoint-security', canUpdate: false })
  })

  it('keeps blocking with the old one, and offers the update, when macOS refuses', async () => {
    const logged = spyOn(console, 'error').mockImplementation(() => {})
    try {
      expect(await start('0.1.0/332', { status: 'failed', code: 8, reason: 'code-signature-invalid', message: 'refused' })).toEqual({ requests: 1, version: '0.1.0/332', mode: 'endpoint-security', canUpdate: true })
      expect(logged.mock.calls).toEqual([['The Endpoint Security extension was not updated: refused']])
    }
    finally {
      logged.mockRestore()
    }
  })

  it('asks for nothing when the running one is the same or newer', async () => {
    for (const installed of ['0.1.0/410', '0.1.0/411'])
      expect(await start(installed, { status: 'activated' })).toMatchObject({ requests: 0, version: installed, canUpdate: false })
  })

  it('reads the version from the extension it carries', () => {
    const dir = tmpDir()
    const executable = path.join(dir, 'Guardian.app/Contents/MacOS/Guardian')
    expect(bundledExtensionVersion(executable)).toBeNull()
    const contents = path.join(bundledExtensionPath(executable), 'Contents')
    fs.mkdirSync(contents, { recursive: true })
    fs.writeFileSync(path.join(contents, 'Info.plist'), plistXml(systemExtensionInfoPlist('0.1.0', '410')))
    expect(bundledExtensionVersion(executable)).toBe('0.1.0/410')
    fs.rmSync(dir, { recursive: true, force: true })
  })
})

describe('system extension state (P11.09)', () => {
  it('parses systemextensionsctl list for each lifecycle state', () => {
    expect(parseSystemExtensionsList('0 extension(s)\n').state).toBe('not-installed')

    const enabled = parseSystemExtensionsList(listing(row(true, true, '0.1.0/1', 'activated enabled')))
    expect(enabled).toMatchObject({ state: 'enabled', enabled: true, active: true, version: '0.1.0/1', teamId: 'TEAMID1234' })

    expect(parseSystemExtensionsList(listing(row(false, true, '0.1.0/1', 'activated waiting for user'))).state).toBe('awaiting-approval')
    expect(parseSystemExtensionsList(listing(row(false, true, '0.1.0/1', 'activated disabled'))).state).toBe('disabled')

    // An update leaves the old copy terminating beside the new active one: the active one wins.
    const updating = parseSystemExtensionsList(listing(
      row(false, false, '0.1.0/1', 'terminated waiting to uninstall on reboot'),
      row(true, true, '0.2.0/2', 'activated enabled'),
    ))
    expect(updating).toMatchObject({ state: 'enabled', version: '0.2.0/2' })

    // Another vendor's extension is not ours.
    expect(parseSystemExtensionsList(listing(row(true, true, '1/1', 'activated enabled').replace(ES_EXTENSION_ID, 'com.example.av'))).state).toBe('not-installed')
  })

  it('reports blocking only when the extension is enabled and the helper is running and fresh', () => {
    const enabled = parseSystemExtensionsList(listing(row(true, true, '0.1.0/1', 'activated enabled')))
    const on = describeEndpointSecurity({ extension: enabled, helper: helper(), bundled: true, now: 12_000 })
    expect(on.mode).toBe('endpoint-security')
    expect(on.note).toContain('Blocking mode is on')

    // An updated app: only a newer extension than the running one is an update.
    for (const [bundledVersion, canUpdate] of [['0.1.0/2', true], ['0.1.0/1', false], ['0.2.0/0', false], [null, false]] as const)
      expect(describeEndpointSecurity({ extension: enabled, helper: helper(), bundled: true, bundledVersion, now: 12_000 })).toMatchObject({ mode: 'endpoint-security', canUpdate, canActivate: false })

    const stale = describeEndpointSecurity({ extension: enabled, helper: helper(), bundled: true, now: 60_000 })
    expect(stale.mode).toBe('fsevents-detection')
    expect(stale.note).toContain('not reporting')

    const refused = describeEndpointSecurity({ extension: enabled, helper: helper({ state: 'not_entitled' }), bundled: true, now: 12_000 })
    expect(refused.mode).toBe('fsevents-detection')
    expect(refused.note).toContain('entitlement')

    const waiting = describeEndpointSecurity({ extension: parseSystemExtensionsList(listing(row(false, true, '0.1.0/1', 'activated waiting for user'))), helper: null, bundled: true })
    expect(waiting).toMatchObject({ mode: 'fsevents-detection', needsApproval: true, canActivate: false })
    expect(waiting.note).toContain('Login Items & Extensions')

    const none = parseSystemExtensionsList('0 extension(s)\n')
    expect(describeEndpointSecurity({ extension: none, helper: null, bundled: true })).toMatchObject({ canActivate: true, needsApproval: false })
    const unbundled = describeEndpointSecurity({ extension: none, helper: null, bundled: false })
    expect(unbundled.canActivate).toBe(false)
    expect(unbundled.note).toContain('FSEvents detection is active')

    for (const view of [on, stale, refused, waiting, unbundled])
      expect(view.note).not.toMatch(/[\u2013\u2014]/)
  })

  it('locates the extension inside the app bundle', () => {
    expect(bundledExtensionPath('/Applications/Guardian.app/Contents/MacOS/Guardian'))
      .toBe(`/Applications/Guardian.app/Contents/Library/SystemExtensions/${ES_EXTENSION_ID}.systemextension`)
  })
})

describe('helper status and event log (P11.09)', () => {
  it('reads the status document and tolerates a missing or torn one', () => {
    const dir = tmpDir()
    const file = path.join(dir, 'status.json')
    expect(readHelperStatus(file)).toBeNull()
    fs.writeFileSync(file, '{"state":"runn')
    expect(readHelperStatus(file)).toBeNull()
    fs.writeFileSync(file, `${JSON.stringify(helper())}\n`)
    expect(readHelperStatus(file)?.deadline_fallbacks).toBe(2)
  })

  it('reads only appended lines, waits for partial lines, and restarts after a roll', () => {
    const dir = tmpDir()
    const log = path.join(dir, 'es.jsonl')
    const line = (verdict: string, p: string) => `${JSON.stringify({ ts: 1, kind: 'auth_exec', pid: 9, path: p, verdict, signature: null, elapsed_us: 5 })}\n`
    fs.writeFileSync(log, line('denied', '/old'))

    const reader = new HelperEventReader(log)
    expect(reader.read()).toEqual([])

    const next = line('deadline_allow', '/a')
    fs.appendFileSync(log, next.slice(0, 20))
    expect(reader.read()).toEqual([])
    fs.appendFileSync(log, `${next.slice(20)}not json\n`)
    expect(reader.read().map(e => e.path)).toEqual(['/a'])

    fs.writeFileSync(log, line('denied', '/new'))
    expect(reader.read().map(e => e.path)).toEqual(['/new'])
  })

  it('turns denials into blocked events and counts deadline misses in the agent', async () => {
    const dir = tmpDir()
    const log = path.join(dir, 'es.jsonl')
    const statusFile = path.join(dir, 'status.json')
    fs.writeFileSync(log, '')
    fs.writeFileSync(statusFile, `${JSON.stringify(helper({ updated_at: Date.now(), denied: 0, deadline_fallbacks: 0, notify_dropped: 3 }))}\n`)
    const notifications: string[] = []
    const agent = new DesktopAgentService({
      dataDir: path.join(dir, 'data'),
      watchedFolders: [],
      onNotification: (_title, body) => notifications.push(body),
      endpointSecurity: {
        eventLog: log,
        statusFile,
        bundled: true,
        listExtensions: () => listing(row(true, true, '0.1.0/1', 'activated enabled')),
        forcePolling: true,
        pollMs: 60_000,
      },
    })
    try {
      await agent.start()
      const events = [
        { ts: 1, kind: 'auth_exec', pid: 77, path: '/Users/x/Downloads/eicar.command', verdict: 'denied', signature: 'Eicar-Test-Signature', elapsed_us: 900 },
        { ts: 2, kind: 'auth_open', pid: 78, path: '/Users/x/huge.iso', verdict: 'deadline_allow', signature: null, elapsed_us: 300_000 },
      ]
      fs.appendFileSync(log, events.map(e => `${JSON.stringify(e)}\n`).join(''))
      expect(agent.pollEndpointSecurity()).toHaveLength(2)

      const watch = agent.getWatchState()
      expect(watch.events[0]).toMatchObject({ path: '/Users/x/Downloads/eicar.command', action: 'blocked', signature: 'Eicar-Test-Signature' })
      expect(notifications[0]).toContain('stopped before it could run')

      const es = await agent.getEndpointSecurity()
      expect(es.mode).toBe('endpoint-security')
      expect(es.blocked).toBe(1)
      expect(es.deadlineMisses.total).toBe(1)
      expect(es.deadlineMisses.recent[0]!.path).toBe('/Users/x/huge.iso')
      expect(es.closeScansDropped).toBe(3)

      const status = await agent.getStatus()
      expect(status.protection.blockingMode).toBe('endpoint-security')
      expect(status.protection.endpointSecurity).toMatchObject({ extensionState: 'enabled', helperState: 'running', deadlineMisses: 1, closeScansDropped: 3 })
      expect((await agent.getSettings()).settings.endpointSecurityApproved).toBe(true)
    }
    finally {
      await agent.stop()
    }
  })
})

describe('a system command that does not answer', () => {
  it('leaves the extension state unknown, and never says it is not installed', async () => {
    const started = Date.now()
    await expect(listSystemExtensions(['/bin/sleep', '30'], 100)).rejects.toThrow('SIGKILL')
    expect(Date.now() - started).toBeLessThan(5_000)
    const unknown = await querySystemExtension(() => listSystemExtensions(['/usr/bin/false']))
    expect(unknown.state).toBe('unknown')
    expect(describeEndpointSecurity({ extension: unknown, helper: null, bundled: true })).toMatchObject({ mode: 'fsevents-detection', canActivate: false })
    // The helper only runs once the extension is approved.
    expect(describeEndpointSecurity({ extension: unknown, helper: helper(), bundled: true, now: 12_000 }).mode).toBe('endpoint-security')
  })

  it('is asked for the listing once by calls that arrive together', async () => {
    let asked = 0
    const agent = new DesktopAgentService({
      dataDir: path.join(tmpDir(), 'data'),
      watchedFolders: [],
      endpointSecurity: { listExtensions: async () => {
        asked++
        await Bun.sleep(20)
        return listing(row(true, true, '0.1.0/1', 'activated enabled'))
      } },
    })
    const answers = await Promise.all([agent.getEndpointSecurity(), agent.getSettings(), agent.getStatus()])
    expect(answers[0].extension.state).toBe('enabled')
    expect(asked).toBe(1)
  })
})

describe('extension activation (P11.09)', () => {
  it('maps the activation library\'s answer onto outcomes', () => {
    expect(parseActivationOutcome('{"status":"awaiting-approval"}')).toEqual({ status: 'awaiting-approval' })
    expect(parseActivationOutcome('{"status":"completed"}')).toEqual({ status: 'activated' })
    expect(parseActivationOutcome('{"status":"completed"}', 'deactivate')).toEqual({ status: 'deactivated' })
    expect(parseActivationOutcome('{"status":"failed","code":8,"message":"bad signature"}'))
      .toEqual({ status: 'failed', code: 8, reason: 'code-signature-invalid', message: 'bad signature' })
    expect(parseActivationOutcome('')).toMatchObject({ status: 'failed', reason: 'library-error' })
  })

  it('fails cleanly when this build has no activation library', async () => {
    const outcome = await requestActivation({ libraryPath: path.join(tmpDir(), 'missing') })
    expect(outcome.status).toBe(process.platform === 'darwin' ? 'failed' : 'unsupported')
  })

  const clang = process.platform === 'darwin' ? Bun.which('clang') : null
  it.skipIf(!clang)('submits a real request that sysextd refuses unsigned, and the agent goes on running', async () => {
    const out = path.join(tmpDir(), 'libguardian-sysext.dylib')
    const build = Bun.spawnSync([clang!, '-fobjc-arc', '-mmacosx-version-min=13.0', '-dynamiclib', '-framework', 'Foundation', '-framework', 'SystemExtensions', '-o', out, path.join(import.meta.dir, '../../app/Desktop/native/guardian-sysext.m')], { stderr: 'pipe', timeout: 120_000, killSignal: 'SIGKILL' })
    expect(build.exitCode).toBe(0)
    const outcome = await requestActivation({ libraryPath: out, timeoutSeconds: 15 })
    // bun is neither signed with com.apple.developer.system-extension.install nor inside an app bundle.
    expect(outcome.status).toBe('failed')
    if (outcome.status === 'failed')
      expect(outcome.code).toBeGreaterThan(0)
    // A second request gets an answer of its own, not the first one's.
    expect((await requestActivation({ libraryPath: out, action: 'deactivate', timeoutSeconds: 15 })).status).toBe('failed')
  }, 180_000)
})

describe('extension bundling and signing (P11.09)', () => {
  it('lays out the extension and seals the app after re-signing it', async () => {
    const { bundleBuildNumber, codesignPlan, endpointSecurityEntitlements, plistXml, systemExtensionInfoPlist, systemExtensionLayout } = await import('../../app/Desktop/bundle')
    const layout = systemExtensionLayout('/build/Guardian.app')
    expect(layout.executable).toBe(`/build/Guardian.app/Contents/Library/SystemExtensions/${ES_EXTENSION_ID}.systemextension/Contents/MacOS/zav-es-helper`)
    expect(layout.activationLibrary).toBe('/build/Guardian.app/Contents/Frameworks/libguardian-sysext.dylib')

    const info = systemExtensionInfoPlist('1.2.3')
    expect(info).toMatchObject({ CFBundleIdentifier: ES_EXTENSION_ID, CFBundlePackageType: 'SYSX', CFBundleVersion: '1.2.3' })
    // Each build carries a new CFBundleVersion so macOS replaces the installed extension.
    expect(systemExtensionInfoPlist('1.2.3', '812')).toMatchObject({ CFBundleShortVersionString: '1.2.3', CFBundleVersion: '812' })
    expect(bundleBuildNumber(undefined, 812, '1.2.3')).toBe('812')
    expect(bundleBuildNumber(' 900 ', 812, '1.2.3')).toBe('900')
    expect(bundleBuildNumber(undefined, undefined, '1.2.3')).toBe('1.2.3')
    expect(() => bundleBuildNumber('nightly', 812, '1.2.3')).toThrow('GUARDIAN_BUILD')
    const ents = endpointSecurityEntitlements('TEAMID1234')
    expect(ents.extension['com.apple.application-identifier']).toBe(`TEAMID1234.${ES_EXTENSION_ID}`)
    expect(ents.installer['com.apple.developer.system-extension.install']).toBe(true)
    expect(plistXml({ a: true, b: 'x<y' })).toContain('<key>a</key>\n\t<true/>\n\t<key>b</key>\n\t<string>x&lt;y</string>')

    expect(codesignPlan({ appDir: '/A.app', identity: 'ID', appEntitlements: '/app.plist' })).toHaveLength(1)
    const plan = codesignPlan({
      appDir: '/A.app',
      identity: 'ID',
      appEntitlements: '/app.plist',
      extension: { bundle: layout.bundle, entitlements: '/es.plist' },
      nested: [layout.activationLibrary, '/A.app/Contents/MacOS/craft-runtime'],
    })
    // Inside out, each with only its own entitlements, and never --deep.
    expect(plan.map(argv => argv.at(-1))).toEqual([layout.activationLibrary, '/A.app/Contents/MacOS/craft-runtime', layout.bundle, '/A.app'])
    expect(plan.slice(0, 2).every(argv => !argv.includes('--entitlements'))).toBe(true)
    expect(plan[2]).toContain('/es.plist')
    expect(plan[3]).toContain('/app.plist')
    expect(plan.every(argv => !argv.includes('--deep') && argv.includes('--timestamp') && argv.includes('runtime'))).toBe(true)
  })

  it('finds every Mach-O file the app\'s signature depends on, by content, deepest first', async () => {
    const { nestedCode } = await import('../../app/Desktop/bundle')
    const app = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-nested-')) + '/Guardian.app'
    const machO = (file: string, magic = 0xCFFAEDFE) => {
      fs.mkdirSync(path.dirname(file), { recursive: true })
      const bytes = Buffer.alloc(16)
      bytes.writeUInt32BE(magic, 0)
      fs.writeFileSync(file, bytes)
    }
    try {
      machO(`${app}/Contents/MacOS/Guardian`)
      machO(`${app}/Contents/MacOS/craft-runtime`)
      machO(`${app}/Contents/Frameworks/libzav.dylib`)
      machO(`${app}/Contents/Frameworks/Engine.framework/Versions/A/Engine`, 0xCAFEBABE)
      machO(`${app}/Contents/Library/SystemExtensions/x.systemextension/Contents/MacOS/zav-es-helper`)
      fs.mkdirSync(`${app}/Contents/Resources`)
      fs.writeFileSync(`${app}/Contents/Resources/readme.txt`, 'not code')
      fs.writeFileSync(`${app}/Contents/Info.plist`, '<plist/>')
      expect(nestedCode(app, 'Guardian')).toEqual([
        `${app}/Contents/Frameworks/Engine.framework/Versions/A/Engine`,
        `${app}/Contents/Frameworks/libzav.dylib`,
        `${app}/Contents/MacOS/craft-runtime`,
      ])
    }
    finally {
      fs.rmSync(path.dirname(app), { recursive: true, force: true })
    }
  })
})
