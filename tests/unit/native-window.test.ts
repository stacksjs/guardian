import { beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { compileNativeScreen, mountNativeScreen, type NativeScreen, status } from '@stacksjs/stx/native/testing'

type Answer = Record<string, unknown> | ReturnType<typeof status>

const PROTECTED = {
  protection: { coverage: 'native', degradedReason: null, policyError: null, realtimeEnabled: true, watchingCount: 3, fullDiskAccessGranted: true, blockingMode: 'fsevents-detection', endpointSecurityNote: 'FSEvents detection is active.', endpointSecurity: {} },
  signatures: { updatedAt: '2026-12-20T10:00:00.000Z' },
}

let code = ''

beforeAll(async () => {
  const file = path.join(import.meta.dir, '../../resources/native/Main.stx')
  code = (await compileNativeScreen(fs.readFileSync(file, 'utf8'), { name: 'Main' })).code
}, 60_000)

/** The window over an agent that gives these answers, by method and path. */
function open(answers: Record<string, () => Answer | Promise<Answer>>): NativeScreen {
  const all: typeof answers = {
    'GET /api/desktop/status': () => PROTECTED,
    'GET /api/desktop/watch': () => ({ enabled: true, watchedFolders: ['/Users/x/Downloads'] }),
    'GET /api/desktop/quarantine': () => ({ items: [] }),
    'GET /api/desktop/settings': () => ({ settings: { schedule: '0 3 * * *', malwareBazaarEnabled: false } }),
    ...answers,
  }
  return mountNativeScreen(code, 'Main', {
    platform: 'macos',
    api: (url, init) => all[`${init.method ?? 'GET'} ${url}`]?.() ?? status(404, { error: `no answer for ${url}` }),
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
    const screen = open({ 'GET /api/desktop/status': () => status(500, { error: 'the engine crashed' }) })
    await screen.waitFor(() => shows(screen, 'the engine crashed'), 'the error')
    expect(shows(screen, 'Real-time protection: Unknown')).toBe(true)
    screen.press(screen.byTestID('nav-quarantine')!)
    await screen.waitFor(() => shows(screen, '0 quarantine record(s)'), 'the quarantine')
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
    const screen = open({ 'POST /api/desktop/watch/toggle': () => status(422, { error: 'settings are read-only' }) })
    await screen.waitFor(() => shows(screen, 'is active'), 'the first reading')
    screen.press(screen.byTestID('nav-realtime')!)
    await screen.waitFor(() => screen.byTestID('realtime-toggle') !== undefined, 'the toggle')
    screen.press(screen.byTestID('realtime-toggle')!)
    await screen.waitFor(() => shows(screen, 'settings are read-only'), 'the error')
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
})
