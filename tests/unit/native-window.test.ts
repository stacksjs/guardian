import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { compileNativeBundle } from '@stacksjs/stx/native'
import { mountNativeScreen, type NativeScreen, status } from '@stacksjs/stx/native/testing'

type Answer = Record<string, unknown> | ReturnType<typeof status>

const PROTECTED = {
  protection: { coverage: 'native', degradedReason: null, policyError: null, realtimeEnabled: true, watchingCount: 3, fullDiskAccessGranted: true, blockingMode: 'fsevents-detection', endpointSecurityNote: 'FSEvents detection is active.', endpointSecurity: {} },
  signatures: { updatedAt: '2026-12-20T10:00:00.000Z' },
}

let code = ''
let work = ''

// Compiled together, as the app's build does it.
beforeAll(async () => {
  const root = path.join(import.meta.dir, '../..')
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-native-'))
  const compiled = await compileNativeBundle({
    screens: { Main: path.join(root, 'resources/native/Main.stx'), Tray: path.join(root, 'resources/native/Tray.stx') },
    initialScreen: 'Main',
    outFile: path.join(work, 'native-screen.js'),
    root,
  })
  code = fs.readFileSync(compiled.outFile!, 'utf8')
}, 60_000)

afterAll(() => {
  fs.rmSync(work, { recursive: true, force: true })
})

/** What a screen asked of the app's windows and menu bar, and a way to send it their events. */
function fakeDesktop() {
  const asked: string[] = []
  const listeners: Record<string, (event: any) => void> = {}
  const listen = (name: string) => (callback: (event: any) => void) => {
    listeners[name] = callback
    return () => { delete listeners[name] }
  }
  return {
    asked,
    listeners,
    desktop: {
      openWindow: async (options: { name: string }) => { asked.push(`open ${options.name}`) },
      quit: async () => { asked.push('quit') },
      onCommand: listen('command'),
      statusItem: { hide: async (id: string) => { asked.push(`hide ${id}`) }, onPopoverShow: listen('show'), onPopoverHide: listen('hide') },
    },
  }
}

/** The window over an agent that gives these answers, by method and path. */
function open(answers: Record<string, () => Answer | Promise<Answer>>, screen: 'Main' | 'Tray' = 'Main', desktop?: Record<string, unknown>): NativeScreen {
  const all: typeof answers = {
    'GET /api/desktop/status': () => PROTECTED,
    'GET /api/desktop/watch': () => ({ enabled: true, watchedFolders: ['/Users/x/Downloads'] }),
    'GET /api/desktop/quarantine': () => ({ items: [] }),
    'GET /api/desktop/settings': () => ({ settings: { schedule: '0 3 * * *', malwareBazaarEnabled: false } }),
    ...answers,
  }
  return mountNativeScreen(code, screen, {
    platform: 'macos',
    ...(desktop ? { craft: { desktop } } : {}),
    api: (url, init) => all[`${init.method ?? 'GET'} ${url}`]?.() ?? status(404, { error: 'Error', message: `no answer for ${url}` }),
  })
}

const shows = (screen: NativeScreen, text: string) => screen.texts().some(t => t.includes(text))

describe('the native window', () => {
  it('claims nothing about protection until the agent has answered', async () => {
    let answer = (_: Answer) => {}
    const screen = open({ 'GET /api/desktop/status': () => new Promise<Answer>((resolve) => {
      answer = resolve
    }) })
    await screen.settle(50)
    expect(shows(screen, 'Real-time protection: Checking...')).toBe(true)
    expect(shows(screen, 'is paused')).toBe(false)
    expect(shows(screen, 'is active')).toBe(false)
    answer(PROTECTED)
    await screen.waitFor(() => shows(screen, 'Real-time protection is active.'), 'the first reading')
  })

  it('says why a reading failed, and shows what the others answered', async () => {
    const screen = open({ 'GET /api/desktop/status': () => status(500, { error: 'Error', message: 'the engine crashed' }) })
    await screen.waitFor(() => shows(screen, 'the engine crashed'), 'the error')
    expect(shows(screen, 'Real-time protection: Unknown')).toBe(true)
    screen.press(screen.byTestID('nav-quarantine')!)
    await screen.waitFor(() => shows(screen, '0 quarantine record(s)'), 'the quarantine')
  })

  it('reads everything again when it gets the focus, and shows a scan the popover ran since', async () => {
    let readings = 0
    let lastScan: Record<string, unknown> | null = null
    const screen = open({
      'GET /api/desktop/status': () => {
        readings++
        return { ...PROTECTED, lastScan }
      },
      'POST /api/desktop/scan/start': () => ({ report: { finishedAt: '2026-12-20T10:00:00.000Z', files: 4, infected: 0, detections: [] } }),
    })
    await screen.waitFor(() => shows(screen, 'No scan since Guardian started.'), 'the first reading')
    screen.press(screen.byTestID('overview-quick-scan')!)
    await screen.waitFor(() => shows(screen, 'Scanned 4 file(s), found 0 threat(s).'), 'its own scan')
    // The scan shows before the reading that follows it has been asked for.
    await screen.waitFor(() => readings === 2, 'the reading after the scan')

    screen.disappear()
    lastScan = { finishedAt: '2026-12-20T11:00:00.000Z', files: 9, infected: 1 }
    screen.appear()
    await screen.waitFor(() => shows(screen, '9 file(s) scanned, 1 threat(s).'), 'the later scan')
    expect(readings).toBe(3)
  })

  it('says when malware detection is off or the policy is not in force', async () => {
    const off = open({ 'GET /api/desktop/status': () => ({ ...PROTECTED, protection: { ...PROTECTED.protection, coverage: 'baseline', degradedReason: 'no signature database' } }) })
    await off.waitFor(() => shows(off, 'Malware detection is off: no signature database'), 'the warning')
    const policy = open({ 'GET /api/desktop/status': () => ({ ...PROTECTED, protection: { ...PROTECTED.protection, policyError: 'policy.json is not valid' } }) })
    await policy.waitFor(() => shows(policy, 'policy.json is not valid'), 'the policy error')
  })

  it('reports what a scan moved to quarantine and what it could not', async () => {
    const screen = open({ 'POST /api/desktop/scan/start': () => ({ report: {
      files: 9,
      infected: 2,
      limited: 1,
      errors: 0,
      detections: [{ action: 'quarantined' }, { action: 'reported' }],
      notQuarantined: [{ path: '/a', error: 'disk full' }],
    } }) })
    await screen.waitFor(() => shows(screen, 'is active'), 'the first reading')
    screen.press(screen.byTestID('overview-quick-scan')!)
    await screen.waitFor(() => shows(screen, 'Scanned 9 file(s), found 2 threat(s). 1 moved to quarantine. 1 could not be moved to quarantine: disk full. 1 file(s) could not be fully scanned.'), 'the result')
  })

  it('says when real-time protection could not be changed', async () => {
    const screen = open({ 'POST /api/desktop/watch/toggle': () => status(422, { error: 'Error', message: 'settings are read-only' }) })
    await screen.waitFor(() => shows(screen, 'is active'), 'the first reading')
    screen.press(screen.byTestID('nav-realtime')!)
    await screen.waitFor(() => screen.byTestID('realtime-toggle') !== undefined, 'the toggle')
    screen.press(screen.byTestID('realtime-toggle')!)
    await screen.waitFor(() => shows(screen, 'settings are read-only'), 'the error')
  })

  it('offers to update an older blocking extension, and to turn blocking on when there is none', async () => {
    for (const [endpointSecurity, title] of [[{ canUpdate: true }, 'Update the blocking extension'], [{ canActivate: true }, 'Turn on blocking mode'], [{}, undefined]] as const) {
      const screen = open({ 'GET /api/desktop/status': () => ({ ...PROTECTED, protection: { ...PROTECTED.protection, endpointSecurity } }) })
      await screen.waitFor(() => shows(screen, 'Real-time protection is active.'), 'the first reading')
      screen.press(screen.byTestID('nav-settings')!)
      await screen.waitFor(() => screen.byTestID('es-mode') !== undefined, 'the settings')
      expect(screen.byTestID('es-activate')?.props.title).toBe(title)
    }
  })

  it('asks for Full Disk Access when it is missing, and shows the host score and exposures', async () => {
    const screen = open({
      'GET /api/desktop/status': () => ({ ...PROTECTED, protection: { ...PROTECTED.protection, fullDiskAccessGranted: false } }),
      'POST /api/desktop/open-settings': () => ({ url: 'x', opened: false }),
      'POST /api/desktop/host-checks': () => ({ score: 82, findings: [{}, {}] }),
      'POST /api/desktop/vulnerabilities': () => ({ exposures: [{}, {}, {}] }),
    })
    await screen.waitFor(() => screen.byTestID('overview-open-fda') !== undefined, 'the Full Disk Access button')
    screen.press(screen.byTestID('overview-open-fda')!)
    await screen.waitFor(() => shows(screen, 'System Settings did not open.'), 'the settings error')
    screen.press(screen.byTestID('nav-host')!)
    await screen.waitFor(() => screen.byTestID('host-run') !== undefined, 'the host section')
    screen.press(screen.byTestID('host-run')!)
    await screen.waitFor(() => shows(screen, 'Host score: 82/100 (2 findings)'), 'the score')
    screen.press(screen.byTestID('nav-vulnerabilities')!)
    await screen.waitFor(() => screen.byTestID('vuln-run') !== undefined, 'the CVE section')
    screen.press(screen.byTestID('vuln-run')!)
    await screen.waitFor(() => shows(screen, 'Exposures: 3'), 'the exposures')
  })

  it('offers to accept a database nobody signed, and to stop accepting one', async () => {
    let accepted = false
    const sent: string[] = []
    const screen = open({
      'GET /api/desktop/status': () => accepted
        ? PROTECTED
        : { ...PROTECTED, protection: { ...PROTECTED.protection, coverage: 'baseline', degradedReason: 'the signature database /db is not signed.', unsignedDatabase: '/db' } },
      'GET /api/desktop/settings': () => ({ settings: { schedule: '0 3 * * *', allowUnsignedDatabase: accepted } }),
      'PATCH /api/desktop/settings': () => {
        accepted = !accepted
        sent.push(String(accepted))
        return {}
      },
    })
    await screen.waitFor(() => shows(screen, 'is not signed'), 'the reason')
    screen.press(screen.byTestID('nav-updates')!)
    await screen.waitFor(() => screen.byTestID('updates-accept-unsigned') !== undefined, 'the choice')
    expect(screen.byTestID('updates-refuse-unsigned')).toBeUndefined()
    screen.press(screen.byTestID('updates-accept-unsigned')!)
    await screen.waitFor(() => screen.byTestID('updates-refuse-unsigned') !== undefined, 'the way back')
    expect(screen.byTestID('updates-accept-unsigned')).toBeUndefined()
    screen.press(screen.byTestID('updates-refuse-unsigned')!)
    await screen.waitFor(() => screen.byTestID('updates-accept-unsigned') !== undefined, 'the choice again')
    expect(sent).toEqual(['true', 'false'])
  })

  it('does what the menu bar item\'s menu says', async () => {
    const { asked, listeners, desktop } = fakeDesktop()
    const screen = open({ 'POST /api/desktop/scan/start': () => ({ report: { files: 4, infected: 0, detections: [], notQuarantined: [] } }) }, 'Main', desktop)
    await screen.waitFor(() => shows(screen, 'is active'), 'the first reading')
    listeners.command!('open-guardian')
    listeners.command!('quick-scan')
    await screen.waitFor(() => shows(screen, 'Scanned 4 file(s), found 0 threat(s).'), 'the scan')
    listeners.command!('quit')
    expect(asked).toEqual(['open main', 'quit'])
  })
})

describe('the menu bar popover', () => {
  const text = (screen: NativeScreen, id: string) => String(screen.byTestID(id)?.props.text ?? screen.byTestID(id)?.children.join(''))

  it('says it is checking each reading before the agent has answered, then shows the answers', async () => {
    let answer = (_: Answer) => {}
    const screen = open({ 'GET /api/desktop/status': () => new Promise<Answer>((resolve) => {
      answer = resolve
    }) }, 'Tray')
    await screen.settle(50)
    for (const id of ['tray-realtime', 'tray-fda', 'tray-signatures', 'tray-threats', 'tray-last-scan'])
      expect({ id, text: text(screen, id) }).toEqual({ id, text: 'Checking...' })
    answer({ ...PROTECTED, trayState: 'protected', signatures: { ageMinutes: 130 }, threats: { quarantinedHeld: 2 }, lastScan: { files: 7, infected: 1 } })
    await screen.waitFor(() => text(screen, 'tray-state') === 'Protected', 'the first reading')
    expect(['tray-realtime', 'tray-fda', 'tray-signatures', 'tray-threats', 'tray-last-scan'].map(id => text(screen, id)))
      .toEqual(['On', 'Granted', 'Built 2h ago', '2', '7 file(s) scanned, 1 threat(s).'])
  })

  it('says the status is unknown when the agent cannot be read, and why detection is off', async () => {
    const failed = open({ 'GET /api/desktop/status': () => status(500, { error: 'Error', message: 'the engine crashed' }) }, 'Tray')
    await failed.waitFor(() => shows(failed, 'the engine crashed'), 'the error')
    expect(text(failed, 'tray-state')).toBe('Status unknown')
    expect(text(failed, 'tray-realtime')).toBe('Unknown')

    const off = open({ 'GET /api/desktop/status': () => ({ ...PROTECTED, trayState: 'attention', protection: { ...PROTECTED.protection, coverage: 'baseline', degradedReason: 'there is no signature database.' } }) }, 'Tray')
    await off.waitFor(() => shows(off, 'Malware detection is off: there is no signature database.'), 'the warning')
    expect(text(off, 'tray-state')).toBe('Needs attention')
  })

  it('reads the status again when it is shown, and opens the main window', async () => {
    const { asked, listeners, desktop } = fakeDesktop()
    let readings = 0
    const screen = open({ 'GET /api/desktop/status': () => {
      readings++
      return PROTECTED
    } }, 'Tray', desktop)
    await screen.waitFor(() => readings === 1, 'the first reading')
    listeners.hide!({ id: 'guardian' })
    listeners.show!({ id: 'guardian' })
    await screen.waitFor(() => readings === 2, 'the second reading')
    screen.press(screen.byTestID('tray-open')!)
    expect(asked).toEqual(['open main', 'hide guardian'])
  })
})
