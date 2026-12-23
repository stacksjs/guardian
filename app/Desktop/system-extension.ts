/**
 * Endpoint Security blocking mode for Guardian's macOS app (P11.09).
 *
 * The blocking engine is `zav-es-helper` from zig-anti-virus, shipped inside the app as a separately
 * signed system extension. This module covers the app's side of it:
 *
 * - whether the extension is installed, waiting for the user's approval or enabled
 *   (`systemextensionsctl list`),
 * - the helper's own status document and its JSON-lines event log (denials, infected closes and
 *   deadline fallbacks), which it writes under `/Library/Logs/Guardian`,
 * - which protection mode is actually in force, with a note the UI shows as is, and
 * - submitting the activation request (`OSSystemExtensionRequest`) through the Objective-C runtime,
 *   which is what makes macOS ask the user to approve the extension.
 *
 * Until Apple grants `com.apple.developer.endpoint-security.client` and the extension is approved,
 * protection stays on FSEvents, which detects malware after it is written rather than blocking it.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'

export const ES_EXTENSION_ID = 'com.stacksjs.guardian.endpoint-security'
export const ES_EXTENSION_BUNDLE = `${ES_EXTENSION_ID}.systemextension`
export const ES_EXTENSION_NAME = 'Guardian Endpoint Security Extension'
export const ES_LOG_DIR = '/Library/Logs/Guardian'
export const ES_STATUS_FILE = path.posix.join(ES_LOG_DIR, 'endpoint-security-status.json')
export const ES_EVENT_LOG = path.posix.join(ES_LOG_DIR, 'endpoint-security.jsonl')
/** System Settings > General > Login Items & Extensions, where the user approves the extension. */
export const EXTENSIONS_SETTINGS_URL = 'x-apple.systempreferences:com.apple.LoginItems-Settings.extension'
/** The helper rewrites its status every 5 s; three missed rewrites means it is not running. */
export const HELPER_STALE_MS = 15_000

export type ExtensionState = 'enabled' | 'awaiting-approval' | 'disabled' | 'starting' | 'uninstalling' | 'not-installed' | 'unsupported' | 'unknown'

export interface ExtensionStatus {
  state: ExtensionState
  enabled: boolean
  active: boolean
  version: string | null
  teamId: string | null
  /** The raw `[...]` state systemextensionsctl printed, for diagnostics. */
  rawState: string | null
}

/** Parse `systemextensionsctl list` for one extension. Prefers its active, enabled entry. */
export function parseSystemExtensionsList(output: string, bundleId: string = ES_EXTENSION_ID): ExtensionStatus {
  const rows: ExtensionStatus[] = []
  for (const line of output.split('\n')) {
    const cols = line.split('\t')
    const idCol = cols.findIndex(col => col.trim().startsWith(`${bundleId} `) || col.trim() === bundleId)
    if (idCol < 0)
      continue
    const raw = /\[([^\]]+)\]\s*$/.exec(line)?.[1]?.trim() ?? null
    const version = /\(([^)]+)\)/.exec(cols[idCol] ?? '')?.[1] ?? null
    rows.push({
      state: stateFromRaw(raw),
      enabled: cols[0]?.trim() === '*',
      active: cols[1]?.trim() === '*',
      version,
      teamId: idCol >= 1 ? (cols[idCol - 1]?.trim() || null) : null,
      rawState: raw,
    })
  }
  if (rows.length === 0)
    return { state: 'not-installed', enabled: false, active: false, version: null, teamId: null, rawState: null }
  return rows.find(r => r.active && r.enabled) ?? rows.find(r => r.active) ?? rows[0]!
}

function stateFromRaw(raw: string | null): ExtensionState {
  const s = (raw ?? '').toLowerCase()
  if (s.includes('terminated') || s.includes('uninstall'))
    return 'uninstalling'
  if (s.includes('waiting for user'))
    return 'awaiting-approval'
  if (s.includes('activated') && s.includes('enabled'))
    return 'enabled'
  if (s.includes('disabled'))
    return 'disabled'
  return 'starting'
}

const LIST_TIMEOUT_MS = 5_000

/**
 * Run `systemextensionsctl list` (no privileges needed) and parse it, or parse
 * what `run` returns in its place. Only macOS has `systemextensionsctl`, so
 * elsewhere the extension is unsupported unless a listing is supplied. A listing
 * that fails or hangs leaves the state `unknown`: it says nothing about the extension.
 */
export async function querySystemExtension(run?: () => string | Promise<string>): Promise<ExtensionStatus> {
  if (!run && process.platform !== 'darwin')
    return { state: 'unsupported', enabled: false, active: false, version: null, teamId: null, rawState: null }
  try {
    return parseSystemExtensionsList(await (run ?? listSystemExtensions)())
  }
  catch {
    return { state: 'unknown', enabled: false, active: false, version: null, teamId: null, rawState: null }
  }
}

/** The listing `command` prints. Throws when it fails or takes longer than `timeoutMs`. */
export async function listSystemExtensions(command: string[] = ['/usr/bin/systemextensionsctl', 'list'], timeoutMs: number = LIST_TIMEOUT_MS): Promise<string> {
  const proc = Bun.spawn(command, { stdout: 'pipe', stderr: 'ignore', timeout: timeoutMs, killSignal: 'SIGKILL' })
  const [stdout, exitCode] = await Promise.all([new Response(proc.stdout).text(), proc.exited])
  if (exitCode !== 0)
    throw new Error(`${command[0]} ended with ${proc.signalCode ?? exitCode}`)
  return stdout
}

export type HelperState = 'running' | 'not_entitled' | 'not_privileged' | 'not_permitted' | 'unsupported' | 'failed'

/** The status document `zav-es-helper` rewrites (see zig-anti-virus `writeStatusJson`). */
export interface HelperStatus {
  state: HelperState
  detail: string | null
  pid: number
  started_at: number
  updated_at: number
  auth_events: number
  allowed_cached: number
  denied: number
  deadline_fallbacks: number
  muted: number
  notify_events: number
  notify_infected: number
  /** Modified-file closes not scanned because the close queue was full (older helpers omit it). */
  notify_dropped?: number
  /** Closes merged into a queued close of the same path. */
  notify_coalesced?: number
  /** AUTH events answered from the helper's own verdict cache. */
  verdict_cache_hits?: number
}

export function readHelperStatus(file: string = ES_STATUS_FILE): HelperStatus | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as HelperStatus
    return typeof parsed.state === 'string' ? parsed : null
  }
  catch {
    return null
  }
}

export type HelperVerdict = 'denied' | 'deadline_allow' | 'deadline_deny' | 'notify_infected' | 'allowed_cached' | 'muted' | 'notify_clean'

/** One line of the helper's event log. */
export interface HelperEvent {
  ts: number
  kind: 'auth_exec' | 'auth_open' | 'notify_close'
  pid: number
  path: string
  verdict: HelperVerdict
  signature: string | null
  elapsed_us: number
}

export function isDeadlineMiss(ev: HelperEvent): boolean {
  return ev.verdict === 'deadline_allow' || ev.verdict === 'deadline_deny'
}

/**
 * Incremental reader for the helper's event log. Keeps a byte offset and only parses what was
 * appended since the last read; when the helper rolls the log (it is shorter than the offset),
 * reading starts over from the beginning of the new file.
 */
export class HelperEventReader {
  private offset = 0
  private partial = ''

  constructor(readonly file: string = ES_EVENT_LOG, options: { fromStart?: boolean } = {}) {
    if (!options.fromStart) {
      try {
        this.offset = fs.statSync(file).size
      }
      catch {
        this.offset = 0
      }
    }
  }

  read(maxBytes = 1024 * 1024): HelperEvent[] {
    let fd: number
    try {
      fd = fs.openSync(this.file, 'r')
    }
    catch {
      return []
    }
    try {
      const size = fs.fstatSync(fd).size
      if (size < this.offset) {
        this.offset = 0
        this.partial = ''
      }
      if (size === this.offset)
        return []
      const length = Math.min(size - this.offset, maxBytes)
      const buf = Buffer.alloc(length)
      const read = fs.readSync(fd, buf, 0, length, this.offset)
      this.offset += read
      const text = this.partial + buf.subarray(0, read).toString('utf8')
      const lines = text.split('\n')
      this.partial = lines.pop() ?? ''
      const events: HelperEvent[] = []
      for (const line of lines) {
        if (!line.trim())
          continue
        try {
          const ev = JSON.parse(line) as HelperEvent
          if (typeof ev.path === 'string' && typeof ev.verdict === 'string')
            events.push(ev)
        }
        catch {
          // A torn or foreign line: skip it, the next one is independent.
        }
      }
      return events
    }
    finally {
      fs.closeSync(fd)
    }
  }
}

export type BlockingMode = 'endpoint-security' | 'fsevents-detection'

export interface EndpointSecurityView {
  mode: BlockingMode
  extension: ExtensionStatus
  helper: HelperStatus | null
  helperFresh: boolean
  /** Whether this build carries the extension, so an activation request can succeed. */
  bundled: boolean
  /** Show the "Turn on blocking mode" action. */
  canActivate: boolean
  /** The app carries a newer extension than the one macOS runs, which stays until it is replaced. */
  canUpdate: boolean
  /** Show the "Open Login Items & Extensions" action. */
  needsApproval: boolean
  note: string
}

const BLOCKING_ON = 'Blocking mode is on: Endpoint Security denies known malware before it runs or opens.'
const FALLBACK = 'FSEvents detection is active: malware is caught and quarantined after it is written, not before it runs.'

/** Decide the protection mode in force and the sentence the app shows for it. */
export function describeEndpointSecurity(input: {
  extension: ExtensionStatus
  helper: HelperStatus | null
  bundled: boolean
  /** The version of the extension in this app, as `bundledExtensionVersion` gives it. */
  bundledVersion?: string | null
  now?: number
}): EndpointSecurityView {
  const { extension, helper, bundled } = input
  const now = input.now ?? Date.now()
  const helperFresh = helper !== null && now - helper.updated_at <= HELPER_STALE_MS
  const base = { extension, helper, helperFresh, bundled, canActivate: false, canUpdate: false, needsApproval: false }

  if (extension.state === 'unsupported')
    return { ...base, mode: 'fsevents-detection', note: 'Endpoint Security blocking is only available on macOS.' }

  if (extension.state === 'unknown') {
    // The helper only runs as the approved extension, so its own fresh report is enough.
    return helper?.state === 'running' && helperFresh
      ? { ...base, mode: 'endpoint-security', note: BLOCKING_ON }
      : { ...base, mode: 'fsevents-detection', note: `macOS did not say whether the Endpoint Security extension is installed. ${FALLBACK}` }
  }

  if (extension.state === 'enabled') {
    const canUpdate = extensionBuild(input.bundledVersion) > extensionBuild(extension.version)
    if (helper?.state === 'running' && helperFresh)
      return { ...base, canUpdate, mode: 'endpoint-security', note: canUpdate ? `${BLOCKING_ON} This app includes a newer version of the extension.` : BLOCKING_ON }
    if (helper && helper.state !== 'running')
      return { ...base, canUpdate, mode: 'fsevents-detection', note: `The Endpoint Security extension is approved but could not start (${helperReason(helper.state)}). ${FALLBACK}` }
    return { ...base, canUpdate, mode: 'fsevents-detection', note: `The Endpoint Security extension is approved but is not reporting. ${FALLBACK}` }
  }

  if (extension.state === 'awaiting-approval') {
    return {
      ...base,
      mode: 'fsevents-detection',
      needsApproval: true,
      note: `Approve "${ES_EXTENSION_NAME}" in System Settings > General > Login Items & Extensions > Endpoint Security Extensions to turn on blocking. ${FALLBACK}`,
    }
  }

  if (extension.state === 'disabled')
    return { ...base, mode: 'fsevents-detection', needsApproval: true, note: `The Endpoint Security extension is turned off in System Settings. ${FALLBACK}` }

  if (extension.state === 'starting' || extension.state === 'uninstalling')
    return { ...base, mode: 'fsevents-detection', note: `The Endpoint Security extension is ${extension.state === 'starting' ? 'starting' : 'being removed'}. ${FALLBACK}` }

  if (bundled)
    return { ...base, mode: 'fsevents-detection', canActivate: true, note: `Turn on blocking mode to install the Endpoint Security extension. ${FALLBACK}` }

  return {
    ...base,
    mode: 'fsevents-detection',
    note: `This build does not include the Endpoint Security extension yet: it ships once Apple grants the entitlement. ${FALLBACK}`,
  }
}

function helperReason(state: HelperState): string {
  switch (state) {
    case 'not_entitled': return 'macOS refused the Endpoint Security entitlement'
    case 'not_privileged': return 'it is not running as root'
    case 'not_permitted': return 'it lacks Full Disk Access'
    case 'unsupported': return 'Endpoint Security is unavailable on this Mac'
    default: return 'see /Library/Logs/Guardian/endpoint-security-status.json'
  }
}

/** Path of the extension inside an app bundle, from the app's main executable path. */
export function bundledExtensionPath(execPath: string): string {
  const contents = path.posix.dirname(path.posix.dirname(execPath))
  return path.posix.join(contents, 'Library', 'SystemExtensions', ES_EXTENSION_BUNDLE)
}

export function isExtensionBundled(execPath: string = process.execPath): boolean {
  return process.platform === 'darwin' && fs.existsSync(path.posix.join(bundledExtensionPath(execPath), 'Contents', 'Info.plist'))
}

/**
 * The version of the extension inside the app, written the way `systemextensionsctl list` prints
 * the installed one (`0.1.0/332`), or null when the app carries none.
 */
export function bundledExtensionVersion(execPath: string = process.execPath): string | null {
  let plist: string
  try {
    plist = fs.readFileSync(path.posix.join(bundledExtensionPath(execPath), 'Contents', 'Info.plist'), 'utf8')
  }
  catch {
    return null
  }
  const value = (key: string) => new RegExp(`<key>${key}</key>\\s*<string>([^<]*)</string>`).exec(plist)?.[1]
  const build = value('CFBundleVersion')
  return build ? `${value('CFBundleShortVersionString') ?? ''}/${build}` : null
}

/** The build number in `0.1.0/332`, which every build raises; 0 when there is none to compare. */
function extensionBuild(version: string | null | undefined): number {
  return Number(/\/(\d+)$/.exec(version ?? '')?.[1] ?? 0)
}

// Activation ---------------------------------------------------------------------------------------

/**
 * The activation code, built from `app/Desktop/native/guardian-sysext.m` into
 * Contents/Frameworks. The agent loads it, because it is the app's main executable: AMFI only
 * honours the restricted system-extension.install entitlement there.
 */
export const SYSEXT_LIBRARY = 'libguardian-sysext.dylib'

export type ActivationOutcome =
  | { status: 'activated' }
  | { status: 'deactivated' }
  | { status: 'reboot-required' }
  | { status: 'awaiting-approval' }
  | { status: 'timeout' }
  | { status: 'failed', code: number, reason: string, message: string }
  | { status: 'unsupported' }

/** OSSystemExtensionErrorCode values (SystemExtensions/OSSystemExtensionError.h). */
const OS_SYSTEM_EXTENSION_ERRORS: Record<number, string> = {
  1: 'unknown',
  2: 'missing-entitlement',
  3: 'unsupported-parent-bundle-location',
  4: 'extension-not-found',
  5: 'extension-missing-identifier',
  6: 'duplicate-extension-identifier',
  7: 'unknown-extension-category',
  8: 'code-signature-invalid',
  9: 'validation-failed',
  10: 'forbidden-by-system-policy',
  11: 'request-canceled',
  12: 'request-superseded',
  13: 'authorization-required',
}

export function activationErrorReason(code: number): string {
  return OS_SYSTEM_EXTENSION_ERRORS[code] ?? 'unknown'
}

/** Map the library's JSON onto an outcome. */
export function parseActivationOutcome(json: string, action: 'activate' | 'deactivate' = 'activate'): ActivationOutcome {
  let parsed: { status?: string, code?: number, message?: string } = {}
  try {
    parsed = JSON.parse(json)
  }
  catch {
    return { status: 'failed', code: -1, reason: 'library-error', message: json || 'the activation library gave no answer' }
  }
  switch (parsed.status) {
    case 'completed': return { status: action === 'activate' ? 'activated' : 'deactivated' }
    case 'reboot-required': return { status: 'reboot-required' }
    case 'awaiting-approval': return { status: 'awaiting-approval' }
    case 'failed': {
      const code = Number(parsed.code ?? -1)
      return { status: 'failed', code, reason: activationErrorReason(code), message: parsed.message ?? '' }
    }
    default:
      return { status: 'failed', code: -1, reason: 'library-error', message: json }
  }
}

/** Where the activation library sits for an app whose main executable is `execPath`. */
export function sysextLibraryPath(execPath: string = process.execPath): string {
  return path.posix.join(path.posix.dirname(path.posix.dirname(execPath)), 'Frameworks', SYSEXT_LIBRARY)
}

const OUTCOME_CAPACITY = 4096
const OUTCOME_POLL_MS = 50

async function openActivationLibrary(file: string) {
  const { dlopen, FFIType } = await import('bun:ffi')
  return dlopen(file, {
    guardian_sysext_start: { args: [FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
    guardian_sysext_outcome: { args: [FFIType.ptr, FFIType.i32], returns: FFIType.i32 },
  }).symbols
}

/**
 * Ask macOS to activate (or deactivate) the bundled extension. A fresh install answers
 * `awaiting-approval`: the user then approves it in System Settings, and the request completes
 * in sysextd without the app. The request must come from the app installed in /Applications,
 * signed with `com.apple.developer.system-extension.install`; anything else fails with an
 * OSSystemExtensionErrorDomain code, returned rather than thrown. The library stays loaded: a
 * request awaiting approval still calls back into it.
 */
export async function requestActivation(options: {
  action?: 'activate' | 'deactivate'
  bundleId?: string
  timeoutSeconds?: number
  libraryPath?: string
} = {}): Promise<ActivationOutcome> {
  if (process.platform !== 'darwin')
    return { status: 'unsupported' }
  const action = options.action ?? 'activate'
  const libraryPath = options.libraryPath ?? sysextLibraryPath()
  if (!fs.existsSync(libraryPath))
    return { status: 'failed', code: 4, reason: 'extension-not-found', message: 'This build does not include the Endpoint Security extension.' }

  const library = await openActivationLibrary(libraryPath)
  const cstr = (value: string) => Buffer.from(`${value}\0`, 'utf8')
  if (library.guardian_sysext_start(cstr(action), cstr(options.bundleId ?? ES_EXTENSION_ID)) !== 0)
    return { status: 'failed', code: -1, reason: 'library-error', message: 'the activation library refused the request' }

  const buffer = Buffer.alloc(OUTCOME_CAPACITY)
  const deadline = Date.now() + (options.timeoutSeconds ?? 30) * 1000
  while (Date.now() < deadline) {
    const length = library.guardian_sysext_outcome(buffer, buffer.length)
    if (length < 0)
      return { status: 'failed', code: -1, reason: 'library-error', message: 'the outcome was too long to read' }
    if (length > 0)
      return parseActivationOutcome(buffer.toString('utf8', 0, length), action)
    await Bun.sleep(OUTCOME_POLL_MS)
  }
  return { status: 'timeout' }
}
