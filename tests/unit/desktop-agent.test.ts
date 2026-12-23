import { describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { DesktopAgentService } from '../../app/Desktop/agent-service'
import { agentEngineEnv, bundleLayout, databaseLocations, dataDir, SYSTEM_DATABASE, windowArgs } from '../../app/Desktop/bundle'
import { EICAR_SIGNATURE, EICAR_TEST_STRING, defaultPolicy, QuarantineStore, savePolicyToFile } from '../../packages/core/src/index'

describe('desktop bundle layout and window arguments (P11.01)', () => {
  it('resolves macOS, Windows, and Linux bundle layouts and data directories cleanly', () => {
    const mac = bundleLayout('/Applications/Guardian.app/Contents/MacOS/Guardian', 'darwin')
    expect(mac.craftBinary).toBe('/Applications/Guardian.app/Contents/MacOS/craft-runtime')
    expect(mac.webRoot).toBe('/Applications/Guardian.app/Contents/Resources/web')
    expect(mac.engineLibDir).toBe('/Applications/Guardian.app/Contents/Frameworks')

    const win = bundleLayout('C:\\Program Files\\Guardian\\Guardian.exe', 'win32')
    expect(win.craftBinary).toBe('C:\\Program Files\\Guardian\\craft-runtime.exe')

    expect(dataDir('darwin', 'Guardian', '/Users/alice')).toBe('/Users/alice/Library/Application Support/Guardian')
    expect(dataDir('linux', 'Guardian', '/home/alice', { XDG_DATA_HOME: '/srv/data' })).toBe('/srv/data/Guardian')
    expect(dataDir('win32', 'Guardian', 'C:\\Users\\alice', { LOCALAPPDATA: 'C:\\Local' })).toBe('C:\\Local\\Guardian')

    const args = windowArgs({
      url: 'http://127.0.0.1:41234/dashboard',
      trayUrl: 'http://127.0.0.1:41234/app/tray',
      title: 'Guardian',
      width: 1120,
      height: 740,
      supportsSystemTray: true,
      supportsTrayPopover: true,
    })
    expect(args).toContain('--system-tray')
    expect(args).toContain('--tray-popover')
    expect(args).toContain('http://127.0.0.1:41234/app/tray')
  })
})

describe('desktop engine loading and signing posture', () => {
  const root = path.resolve(import.meta.dir, '../..')
  const mac = bundleLayout('/Applications/Guardian.app/Contents/MacOS/Guardian', 'darwin')

  it('gives the agent only the bundled engine library, never an inherited one', () => {
    const inherited = { HOME: '/Users/alice', ZAV_LIB_PATH: '/tmp/evil.dylib', GUARDIAN_ZAV_FFI_MODULE: '/tmp/evil.ts' }
    const bundled = agentEngineEnv(inherited, mac, 'darwin', file => file === '/Applications/Guardian.app/Contents/Frameworks/libzav.dylib')
    expect(bundled).toEqual({ HOME: '/Users/alice', ZAV_LIB_PATH: '/Applications/Guardian.app/Contents/Frameworks/libzav.dylib' })

    const none = agentEngineEnv(inherited, mac, 'darwin', () => false)
    expect(none).toEqual({ HOME: '/Users/alice' })
  })

  it('keeps library validation on and registers no URL scheme it cannot handle', () => {
    const entitlements = fs.readFileSync(path.join(root, 'app/Desktop/Entitlements.plist'), 'utf8')
    expect(entitlements).not.toContain('<key>com.apple.security.cs.disable-library-validation</key>')
    const info = JSON.parse(fs.readFileSync(path.join(root, 'app/Desktop/Info.plist.json'), 'utf8')) as Record<string, unknown>
    expect(info.CFBundleURLTypes).toBeUndefined()
  })
})

describe('the signature database of an app opened from Finder', () => {
  const unsigned = Object.assign(new Error('unsigned database'), { status: 5 })
  /** An engine that takes a database only when unsigned ones are accepted, as zav does for one compiled here. */
  const loader = (opened: string[]) => async () => ({
    version: () => 'test',
    open: (file: string, options: { allowUnsigned?: boolean }) => {
      if (!options.allowUnsigned)
        throw unsigned
      opened.push(file)
      const clean = { outcome: 'clean' as const, clean: true, signature: null, source: 'clamav' as const, severity: 'info' as const, sha256: '', bytes: 0, containerPath: null }
      return { scanBuffer: () => clean, scanPath: () => clean, reload: () => {} }
    },
  })

  it('is looked for in the system folder first, then in the user\'s own', () => {
    expect(databaseLocations('/Users/alice/Library/Application Support/Guardian')).toEqual([
      SYSTEM_DATABASE,
      '/Users/alice/Library/Application Support/Guardian/zav/guardian.zavdb',
    ])
  })

  it('is waited for, rather than reported missing while it loads', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-slow-'))
    const database = path.join(tmpDir, 'large.zavdb')
    fs.writeFileSync(database, 'db')
    const engine = loader([])
    const agent = new DesktopAgentService({ dataDir: path.join(tmpDir, 'data'), watchedFolders: [], engineOptions: { dbPath: database, allowUnsignedDb: true, ffiLoader: async () => {
      await Bun.sleep(150)
      return engine()
    } } })
    try {
      const started = agent.start()
      expect((await agent.getStatus()).protection.coverage).toBe('native')
      await started
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('makes the Mac protected only while a folder is watched', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-folders-'))
    const downloads = path.join(tmpDir, 'Downloads')
    fs.mkdirSync(downloads)
    const database = path.join(tmpDir, 'signed.zavdb')
    fs.writeFileSync(database, 'db')
    const agent = new DesktopAgentService({ dataDir: path.join(tmpDir, 'data'), watchedFolders: [downloads], engineOptions: { dbPath: database, allowUnsignedDb: true, ffiLoader: loader([]) } })
    agent.checkFullDiskAccess = () => ({ granted: true, settingsUrl: '' })
    try {
      await agent.start()
      expect((await agent.getStatus()).trayState).toBe('protected')
      agent.setWatchedFolders([])
      expect((await agent.getStatus()).trayState).toBe('attention')
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('is picked up when it is put in place later, and used unsigned only once the user says so', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-db-'))
    const downloads = path.join(tmpDir, 'Downloads')
    fs.mkdirSync(downloads)
    const system = path.join(tmpDir, 'system.zavdb')
    const own = path.join(tmpDir, 'own.zavdb')
    const opened: string[] = []
    const envDb = process.env.GUARDIAN_ZAV_DB
    const envUnsigned = process.env.ZAV_ALLOW_UNSIGNED
    delete process.env.GUARDIAN_ZAV_DB
    delete process.env.ZAV_ALLOW_UNSIGNED
    const start = async () => {
      const agent = new DesktopAgentService({ dataDir: path.join(tmpDir, 'data'), watchedFolders: [downloads], databaseLocations: [system, own], engineOptions: { ffiLoader: loader(opened) } })
      await agent.start()
      return agent
    }
    let agent = await start()
    try {
      expect((await agent.getStatus()).protection).toMatchObject({ coverage: 'baseline', unsignedDatabase: null, degradedReason: expect.stringContaining(own) })

      fs.writeFileSync(own, 'db')
      expect(await agent.checkUpdates()).toMatchObject({ status: 'no-database', message: expect.stringContaining('accept it in Updates') })
      expect((await agent.getStatus()).protection).toMatchObject({ coverage: 'baseline', unsignedDatabase: own, watchingCount: 0 })
      expect(opened).toEqual([])

      await agent.updateSettings({ allowUnsignedDatabase: true })
      expect((await agent.getStatus()).protection).toMatchObject({ coverage: 'native', degradedReason: null, unsignedDatabase: null, watchingCount: 1 })
      expect(opened).toEqual([own])

      // Kept for the next start, where the administrator's database now comes first.
      await agent.stop()
      fs.writeFileSync(system, 'db')
      agent = await start()
      expect((await agent.getStatus()).protection.coverage).toBe('native')
      expect(opened).toEqual([own, system])

      await agent.updateSettings({ allowUnsignedDatabase: false })
      expect((await agent.getStatus()).protection).toMatchObject({ coverage: 'baseline', unsignedDatabase: system, watchingCount: 0 })
    }
    finally {
      await agent.stop()
      if (envDb !== undefined)
        process.env.GUARDIAN_ZAV_DB = envDb
      if (envUnsigned !== undefined)
        process.env.ZAV_ALLOW_UNSIGNED = envUnsigned
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  }, 30_000)
})

describe('desktop agent real-time watcher and quarantine (P11.02 & P11.03)', () => {
  it('catches EICAR dropped into a watched folder, notifies, and quarantines within 2 seconds', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-agent-'))
    const downloads = path.join(tmpDir, 'Downloads')
    fs.mkdirSync(downloads, { recursive: true })
    const notifications: Array<{ title: string, body: string }> = []

    const agent = new DesktopAgentService({
      dataDir: path.join(tmpDir, 'data'),
      watchedFolders: [downloads],
      debounceMs: 40,
      onNotification: (title, body) => notifications.push({ title, body }),
    })

    try {
      await agent.start()
      // Temp .part downloads are skipped while still being written
      const partFile = path.join(downloads, 'installer.bin.part')
      fs.writeFileSync(partFile, EICAR_TEST_STRING, 'ascii')
      await Bun.sleep(120)
      expect(fs.existsSync(partFile)).toBe(true)

      // Final file dropped into Downloads is detected, quarantined, and notified well under 2s
      const startMs = Date.now()
      const dropped = path.join(downloads, 'eicar-drop.com')
      fs.writeFileSync(dropped, EICAR_TEST_STRING, 'ascii')

      let caught = false
      while (Date.now() - startMs < 2000) {
        if (agent.listQuarantine().length > 0 && notifications.length > 0) {
          caught = true
          break
        }
        await Bun.sleep(40)
      }

      expect(caught).toBe(true)
      expect(fs.existsSync(dropped)).toBe(false)
      expect(notifications[0]?.body).toContain(EICAR_SIGNATURE)

      const qItems = agent.listQuarantine()
      expect(qItems.length).toBe(1)
      expect(qItems[0]!.signature).toBe(EICAR_SIGNATURE)

      // MalwareBazaar stays off by default and refuses enabling without key + terms
      expect((await agent.getSettings()).settings.malwareBazaarEnabled).toBe(false)
      await expect(agent.updateSettings({ malwareBazaarEnabled: true })).rejects.toThrow(/API key/)

      // Status reports tray state and threats count accurately
      const status = await agent.getStatus()
      expect(status.threats.quarantinedHeld).toBe(1)
      expect(status.trayState).toBe('attention')
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

describe('desktop watcher verdicts', () => {
  it('records a file the engine could not finish scanning as unscanned, not as a threat', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-limited-'))
    const downloads = path.join(tmpDir, 'Downloads')
    fs.mkdirSync(downloads, { recursive: true })
    const notifications: string[] = []
    const limited = { outcome: 'limited' as const, clean: false, signature: null, source: 'clamav' as const, severity: 'info' as const, sha256: '', bytes: 0, containerPath: null }
    const agent = new DesktopAgentService({
      dataDir: path.join(tmpDir, 'data'),
      watchedFolders: [downloads],
      debounceMs: 40,
      onNotification: title => notifications.push(title),
      engineOptions: {
        dbPath: '/fake.zavdb',
        ffiLoader: async () => ({ version: () => 'test', open: () => ({ scanBuffer: () => limited, scanPath: () => limited }) }),
      },
    })
    try {
      await agent.start()
      fs.writeFileSync(path.join(downloads, 'huge.iso'), 'too big to finish')
      const started = Date.now()
      while (agent.getWatchState().events.length === 0 && Date.now() - started < 15_000)
        await Bun.sleep(40)
      expect(agent.getWatchState().events[0]).toMatchObject({ action: 'unscanned', clean: false })
      expect((await agent.getStatus()).threats.recentDetections).toBe(0)
      expect(agent.listQuarantine()).toEqual([])
      expect(notifications).toEqual([])
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  }, 30_000)
})

describe('desktop watcher and restores', () => {
  async function waitFor(check: () => boolean, ms = 15_000): Promise<boolean> {
    const started = Date.now()
    while (Date.now() - started < ms) {
      if (check())
        return true
      await Bun.sleep(40)
    }
    return check()
  }

  it('leaves a file the user restored over its detection alone, and skips excluded folders', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-restore-'))
    const downloads = path.join(tmpDir, 'Downloads')
    const dataDir = path.join(tmpDir, 'data')
    fs.mkdirSync(path.join(downloads, 'node_modules'), { recursive: true })
    fs.mkdirSync(dataDir, { recursive: true })
    savePolicyToFile(path.join(dataDir, 'policy.json'), { ...defaultPolicy('desktop'), exclusions: ['**/node_modules/**'] })
    const agent = new DesktopAgentService({ dataDir, watchedFolders: [downloads], debounceMs: 40 })
    try {
      await agent.start()
      const dropped = path.join(downloads, 'sample.com')
      fs.writeFileSync(dropped, EICAR_TEST_STRING, 'ascii')
      expect(await waitFor(() => agent.listQuarantine().length === 1)).toBe(true)

      const [record] = agent.listQuarantine()
      await agent.restoreQuarantine(record!.id, { overrideSignature: true, reason: 'my own test file' })
      expect(fs.existsSync(dropped)).toBe(true)
      fs.utimesSync(dropped, new Date(), new Date())
      expect(await waitFor(() => agent.getWatchState().events.some(e => e.action === 'allowed'))).toBe(true)
      expect(fs.existsSync(dropped)).toBe(true)
      expect(agent.listQuarantine().filter(r => r.state === 'held')).toEqual([])

      // Changed contents are a new file: detected again.
      fs.writeFileSync(dropped, `${EICAR_TEST_STRING}\n`, 'ascii')
      expect(await waitFor(() => !fs.existsSync(dropped))).toBe(true)

      const excluded = path.join(downloads, 'node_modules', 'fixture.com')
      fs.writeFileSync(excluded, EICAR_TEST_STRING, 'ascii')
      await Bun.sleep(400)
      expect(fs.existsSync(excluded)).toBe(true)
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  }, 60_000)

  it('leaves a restored file alone in a scan too, and reports the ones it could not quarantine', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-rescan-'))
    const real = path.join(tmpDir, 'real')
    const downloads = path.join(tmpDir, 'Downloads')
    fs.mkdirSync(real)
    fs.symlinkSync(real, downloads)
    const agent = new DesktopAgentService({ dataDir: path.join(tmpDir, 'data'), watchedFolders: [] })
    try {
      const kept = path.join(real, 'kept.com')
      fs.writeFileSync(kept, EICAR_TEST_STRING, 'ascii')
      expect((await agent.runScan([kept])).detections[0]).toMatchObject({ action: 'quarantined' })
      await agent.restoreQuarantine(agent.listQuarantine()[0]!.id, { overrideSignature: true, reason: 'my own test file' })

      const other = path.join(real, 'other.com')
      fs.writeFileSync(other, EICAR_TEST_STRING, 'ascii')
      const report = await agent.runScan([path.join(downloads, 'kept.com'), path.join(downloads, 'other.com')])
      expect(report.infected).toBe(2)
      expect(report.detections.map(d => d.action)).toEqual(['reported', 'quarantined'])
      expect(report.notQuarantined).toEqual([])
      expect(fs.existsSync(kept)).toBe(true)
      expect(fs.existsSync(other)).toBe(false)

      const quarantineFile = QuarantineStore.prototype.quarantineFile
      QuarantineStore.prototype.quarantineFile = () => {
        throw new Error('disk full')
      }
      try {
        fs.writeFileSync(other, EICAR_TEST_STRING, 'ascii')
        const failed = await agent.runScan([other])
        expect(failed.detections[0]!.action).toBe('reported')
        expect(failed.notQuarantined).toEqual([{ path: other, error: 'disk full' }])
        expect(agent.getScanProgress().state).toBe('idle')
      }
      finally {
        QuarantineStore.prototype.quarantineFile = quarantineFile
      }
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('says when policy.json is not valid, and does not write over it', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-policy-'))
    const policyFile = path.join(tmpDir, 'policy.json')
    fs.writeFileSync(policyFile, '{"exclusions": ["/keep/**"],')
    const agent = new DesktopAgentService({ dataDir: tmpDir, watchedFolders: [] })
    try {
      const status = await agent.getStatus()
      expect(status.protection.policyError).toContain('policy.json is not valid')
      expect(status.trayState).toBe('attention')
      await expect(agent.updateSettings({ schedule: '0 5 * * *' })).rejects.toThrow('not a valid policy')
      expect(fs.readFileSync(policyFile, 'utf8')).toBe('{"exclusions": ["/keep/**"],')
      expect((await agent.getSettings()).settings.schedule).toBe('0 3 * * *')

      savePolicyToFile(policyFile, { ...defaultPolicy('desktop'), exclusions: ['/keep/**'] })
      expect((await agent.updateSettings({ schedule: '0 5 * * *' })).policy).toMatchObject({ schedule: '0 5 * * *', exclusions: ['/keep/**'] })
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('still reports its status when the engine does not answer', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-engine-'))
    const agent = new DesktopAgentService({ dataDir: tmpDir, watchedFolders: [], engineOptions: { socketPath: path.join(tmpDir, 'none.sock') } })
    try {
      expect(await agent.getStatus()).toMatchObject({ engineVersion: null, trayState: 'attention', protection: { degradedReason: expect.any(String) } })
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('reports signature age from the loaded database, and never claims an update it did not do', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-sigs-'))
    const agent = new DesktopAgentService({ dataDir: tmpDir, watchedFolders: [] })
    try {
      await agent.start()
      expect((await agent.getStatus()).signatures.updatedAt).toBeNull()
      expect(await agent.checkUpdates()).toMatchObject({ status: 'no-database', updatedAt: null })
    }
    finally {
      await agent.stop()
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('stores the MalwareBazaar key and only then calls it configured', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-mb-'))
    try {
      // An earlier version marked the key configured without keeping it.
      fs.writeFileSync(path.join(tmpDir, 'desktop-settings.json'), JSON.stringify({ malwareBazaarEnabled: true, malwareBazaarKeyConfigured: true, malwareBazaarTermsAccepted: true }))
      const agent = new DesktopAgentService({ dataDir: tmpDir, watchedFolders: [] })
      expect((await agent.getSettings()).settings).toMatchObject({ malwareBazaarEnabled: false, malwareBazaarKeyConfigured: false })

      const key = 'mb-key-0123456789abcdef'
      const settings = await agent.updateSettings({ malwareBazaarEnabled: true, malwareBazaarApiKey: key, malwareBazaarTermsAccepted: true })
      expect(settings.settings).toMatchObject({ malwareBazaarEnabled: true, malwareBazaarKeyConfigured: true })
      expect(JSON.stringify(settings)).not.toContain(key)
      const keyFile = path.join(tmpDir, 'malwarebazaar.key')
      expect(fs.readFileSync(keyFile, 'utf8').trim()).toBe(key)
      expect(fs.statSync(keyFile).mode & 0o777).toBe(0o600)
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

describe('desktop enrolment', () => {
  it('enrols only with an https server or one on this Mac, and never sends the token otherwise', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-enrol-'))
    const sent: string[] = []
    const fetchImpl = (async (input: string | URL | Request) => {
      sent.push(String(input))
      return new Response(JSON.stringify({ hostId: 3, nodeId: 'n-3', credential: 'gdh_desktop', feedKey: null }), { status: 201, headers: { 'Content-Type': 'application/json' } })
    }) as unknown as typeof fetch
    try {
      const agent = new DesktopAgentService({ dataDir: path.join(tmpDir, 'Guardian'), watchedFolders: [], fetchImpl })
      // Private to the user: it holds the credential enrolment writes.
      expect(fs.statSync(path.join(tmpDir, 'Guardian')).mode & 0o777).toBe(0o700)
      await expect(agent.enrolWithServer('http://guardian.example.test', 'gde_tok')).rejects.toThrow('plaintext')
      expect(sent).toEqual([])
      expect((await agent.enrolWithServer('http://127.0.0.1:3008', 'gde_tok', 'mac-3')).serverUrl).toBe('http://127.0.0.1:3008')
      expect((await agent.enrolWithServer('https://guardian.example.test/', 'gde_tok', 'mac-3')).serverUrl).toBe('https://guardian.example.test')
      expect(sent).toEqual(['http://127.0.0.1:3008/api/hosts/enrol', 'https://guardian.example.test/api/hosts/enrol'])
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

describe('desktop agent settings (P0 #3)', () => {
  it('never returns the enrolment credential to the window', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-settings-'))
    const dataDir = path.join(tmpDir, 'data')
    fs.mkdirSync(dataDir, { recursive: true })
    const credential = 'gd_host_secret_value_that_must_stay_inside_the_agent'
    fs.writeFileSync(path.join(dataDir, 'enrolment.json'), JSON.stringify({
      serverUrl: 'https://guardian.example.test',
      hostId: 7,
      hostName: 'laptop-7',
      nodeId: 'node-7',
      credential,
      feedKey: { keyId: 'k1', publicKey: 'pk' },
      enrolledAt: '2026-01-01T00:00:00.000Z',
    }))
    try {
      const agent = new DesktopAgentService({ dataDir, watchedFolders: [] })
      const settings = await agent.getSettings()
      expect(JSON.stringify(settings)).not.toContain(credential)
      expect(settings.enrolled).toEqual({
        serverUrl: 'https://guardian.example.test',
        hostId: 7,
        hostName: 'laptop-7',
        nodeId: 'node-7',
        enrolledAt: '2026-01-01T00:00:00.000Z',
        feedKeyPinned: true,
      })
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
