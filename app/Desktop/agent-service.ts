/**
 * Stateful desktop agent service powering Guardian's native macOS app and menu bar popover (P11.02).
 *
 * Uses `@guardian/core` (no runtime Bun.build and no import.meta.dir file reads), watches
 * configured folders with debouncing and write-stability checks so files still being downloaded
 * are skipped until finished, quarantines detections automatically, and exposes typed state for
 * both the main window and the menu bar popover.
 */
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import {
  type CveAuditReport,
  type DetectionReport,
  type DetectionSource,
  EngineClient,
  type EngineClientOptions,
  EngineUnavailableError,
  GuardianApiClient,
  type GuardianPolicy,
  type HostCheckReport,
  quarantineDetections,
  type QuarantineFailure,
  QuarantineStore,
  type ScanOutcome,
  type ScanReport,
  type Severity,
  type FolderWatcher,
  type ZavFfiWatcherHandle,
  defaultPolicy,
  enrolmentServerUrl,
  GUARDIAN_VERSION,
  loadEnrolmentConfig,
  loadPolicyFromFile,
  saveEnrolmentConfig,
  savePolicyToFile,
  shouldExcludePath,
  validatePolicy,
  verdictOutcome,
  watchFolder,
} from '../../packages/core/src/index'
import { FULL_DISK_ACCESS_SETTINGS_URL } from './bundle'
import {
  type ActivationOutcome,
  type EndpointSecurityView,
  type ExtensionStatus,
  type HelperEvent,
  ES_EVENT_LOG,
  ES_STATUS_FILE,
  EXTENSIONS_SETTINGS_URL,
  HelperEventReader,
  bundledExtensionVersion,
  describeEndpointSecurity,
  isDeadlineMiss,
  isExtensionBundled,
  querySystemExtension,
  readHelperStatus,
  requestActivation,
} from './system-extension'

export type TrayIconState = 'protected' | 'attention' | 'scanning'

export interface WatchEventEntry {
  id: string
  occurredAt: string
  path: string
  clean: boolean
  signature: string | null
  /**
   * `unscanned`: a limit stopped the scan or it failed, so the file is neither clean nor a threat.
   * `allowed`: the user restored this exact file over its detection.
   */
  action: 'clean' | 'quarantined' | 'reported' | 'blocked' | 'unscanned' | 'allowed'
}

const DETECTION_ACTIONS: ReadonlySet<WatchEventEntry['action']> = new Set(['quarantined', 'reported', 'blocked'])

export interface DesktopSettings {
  realtimeEnabled: boolean
  watchedFolders: string[]
  quarantineOnDetect: boolean
  malwareBazaarEnabled: boolean
  malwareBazaarKeyConfigured: boolean
  malwareBazaarTermsAccepted: boolean
  schedule: string
  endpointSecurityApproved: boolean
  /** Whether the user accepts a signature database nobody signed, such as one compiled on this Mac. */
  allowUnsignedDatabase: boolean
}

export interface DesktopAgentOptions {
  dataDir?: string
  engineOptions?: EngineClientOptions
  /**
   * Where to look for the signature database, in order, when neither `engineOptions` nor
   * `GUARDIAN_ZAV_DB` names one. None by default; the app passes `databaseLocations()`.
   */
  databaseLocations?: string[]
  watchedFolders?: string[]
  debounceMs?: number
  onNotification?: (title: string, body: string) => void
  fetchImpl?: typeof fetch
  endpointSecurity?: EndpointSecurityOptions
}

/** Where the Endpoint Security helper reports, and how to probe the extension (tests override). */
export interface EndpointSecurityOptions {
  statusFile?: string
  eventLog?: string
  /** Output of `systemextensionsctl list`; the real command when omitted. */
  listExtensions?: () => string | Promise<string>
  /** Whether this build carries the extension; probed from the app bundle when omitted. */
  bundled?: boolean
  /** The version of the extension in this app; read from the bundle when omitted. */
  bundledVersion?: string
  /** Activation library; Contents/Frameworks/libguardian-sysext.dylib when omitted. */
  libraryPath?: string
  /** Submits the activation request; `requestActivation` when omitted. */
  activate?: () => Promise<ActivationOutcome>
  pollMs?: number
  /** Poll the helper's log even off macOS (tests). */
  forcePolling?: boolean
}

const ES_EXTENSION_CACHE_MS = 5_000

/** A time as the user's Mac writes it. */
const BUILT_AT = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })

/** `file` with its symlinks followed, or its absolute path when it is gone. */
function realPath(file: string): string {
  try {
    return fs.realpathSync(file)
  }
  catch {
    return path.resolve(file)
  }
}

const TEMP_DOWNLOAD_SUFFIXES = ['.part', '.crdownload', '.download', '.tmp']

/** Settings the user has to correct before they can be saved. */
export class DesktopSettingsError extends Error {}

export class DesktopAgentService {
  readonly dataDir: string
  private readonly quarantineDir: string
  private readonly policyFile: string
  private readonly settingsFile: string
  private readonly enrolmentFile: string
  private engine: EngineClient
  private readonly engineOptions: EngineClientOptions
  private readonly databaseLocations: string[]
  /** The engine being opened, which takes a moment for a large database. */
  private opening: Promise<void> = Promise.resolve()
  /** Why the configured engine could not open, when the policy is fail-closed. */
  private engineError: string | null = null
  private readonly quarantine: QuarantineStore
  private readonly debounceMs: number
  private readonly onNotification: ((title: string, body: string) => void) | undefined
  private readonly fetchImpl: typeof fetch | undefined

  private watchers: FolderWatcher[] = []
  private nativeWatcher: ZavFfiWatcherHandle | null = null
  private nativeWatchedCount = 0
  private watchMode: 'zav-fsevents' | 'fs-watch' | 'stopped' = 'stopped'
  private watchEvents: WatchEventEntry[] = []
  private scanHistory: ScanReport[] = []
  private lastHostReport: HostCheckReport | null = null
  private lastCveReport: CveAuditReport | null = null
  private settings: DesktopSettings
  private readonly esOptions: EndpointSecurityOptions
  private esReader: HelperEventReader | null = null
  private esTimer: ReturnType<typeof setInterval> | null = null
  private esExtensionCache: { at: number, status: Promise<ExtensionStatus> } | null = null
  private esDeadlineMisses: HelperEvent[] = []
  private esDeadlineMissCount = 0
  private esBlocked = 0

  private scanProgress: {
    state: 'idle' | 'scanning' | 'error'
    target: string | null
    filesScanned: number
    bytesScanned: number
    currentPath: string | null
    error: string | null
  } = {
    state: 'idle',
    target: null,
    filesScanned: 0,
    bytesScanned: 0,
    currentPath: null,
    error: null,
  }

  constructor(options: DesktopAgentOptions = {}) {
    this.dataDir = path.resolve(options.dataDir ?? path.join(os.homedir(), 'Library', 'Application Support', 'Guardian'))
    // Private to the user: it holds the enrolment credential and quarantined files.
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 })
    this.quarantineDir = path.join(this.dataDir, 'quarantine')
    this.policyFile = path.join(this.dataDir, 'policy.json')
    this.settingsFile = path.join(this.dataDir, 'desktop-settings.json')
    this.enrolmentFile = path.join(this.dataDir, 'enrolment.json')
    this.debounceMs = options.debounceMs ?? 120
    this.onNotification = options.onNotification
    this.fetchImpl = options.fetchImpl
    this.esOptions = options.endpointSecurity ?? {}

    const defaultFolders = options.watchedFolders ?? [
      path.join(os.homedir(), 'Downloads'),
      path.join(os.homedir(), 'Desktop'),
      path.join(os.homedir(), 'Documents'),
    ]

    this.settings = this.loadSettings(defaultFolders)
    this.engineOptions = options.engineOptions ?? {}
    this.databaseLocations = options.databaseLocations ?? []
    this.engine = this.newEngine()
    this.quarantine = new QuarantineStore(this.quarantineDir)
  }

  /** An engine on the signature database there is now, not opened yet. */
  private newEngine(): EngineClient {
    const named = this.engineOptions.dbPath ?? (process.env.GUARDIAN_ZAV_DB?.trim() || undefined)
    return new EngineClient({
      ...this.engineOptions,
      policy: this.loadPolicy(),
      dbPath: named ?? this.databaseLocations.find(file => fs.existsSync(file)),
      // Undefined leaves the choice to ZAV_ALLOW_UNSIGNED.
      allowUnsignedDb: this.engineOptions.allowUnsignedDb ?? (this.settings.allowUnsignedDatabase || undefined),
    })
  }

  private openEngine(): Promise<void> {
    this.opening = this.tryOpenEngine()
    return this.opening
  }

  private async tryOpenEngine(): Promise<void> {
    try {
      await this.engine.open()
      this.engineError = null
    }
    catch (err) {
      if (!(err instanceof EngineUnavailableError))
        throw err
      // Fail closed: no scans or real-time protection on an engine that is not the configured one.
      this.engineError = err.message
    }
  }

  /** Start over with the database there is now, watching with it as before. */
  private async replaceEngine(): Promise<void> {
    const previous = this.engine
    this.stopWatching()
    this.engine = this.newEngine()
    await this.openEngine()
    await previous.close()
    if (this.settings.realtimeEnabled)
      this.startWatching()
  }

  /** Why malware detection is off or degraded, in terms of what the user can do about it here. */
  private degradedReason(): string | null {
    const unsigned = this.engine.unsignedDatabasePath()
    if (unsigned)
      return `the signature database ${unsigned} is not signed. If you compiled it on this Mac, accept it in Updates.`
    const { mode, degradedReason } = this.engine.coverage()
    if (mode === 'baseline' && !this.engineError && this.databaseLocations.length > 0)
      return `there is no signature database. Put one at ${this.databaseLocations.join(' or ')}, then reload signatures in Updates.`
    return degradedReason
  }

  /** The policy in force: `policy.json`, or the default when there is none or it is not valid. */
  private loadPolicy(): GuardianPolicy {
    try {
      return this.readPolicyFile() ?? defaultPolicy('desktop')
    }
    catch {
      return defaultPolicy('desktop')
    }
  }

  /** `policy.json`, or null when there is none. Throws when it is not a valid policy. */
  private readPolicyFile(): GuardianPolicy | null {
    return fs.existsSync(this.policyFile) ? loadPolicyFromFile(this.policyFile) : null
  }

  /** Why `policy.json` is not in force, or null when it is or there is none. */
  private policyError(): string | null {
    try {
      this.readPolicyFile()
      return null
    }
    catch (err) {
      return `policy.json is not valid, so the default policy applies: ${err instanceof Error ? err.message : String(err)}`
    }
  }

  private loadSettings(defaultFolders: string[]): DesktopSettings {
    // Earlier versions marked the key configured without storing it: the file is the record.
    const keyStored = fs.existsSync(this.malwareBazaarKeyFile)
    if (fs.existsSync(this.settingsFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.settingsFile, 'utf8')) as Partial<DesktopSettings>
        return {
          realtimeEnabled: parsed.realtimeEnabled ?? true,
          watchedFolders: Array.isArray(parsed.watchedFolders) ? parsed.watchedFolders : defaultFolders,
          quarantineOnDetect: parsed.quarantineOnDetect ?? true,
          malwareBazaarEnabled: (parsed.malwareBazaarEnabled ?? false) && keyStored,
          malwareBazaarKeyConfigured: keyStored,
          malwareBazaarTermsAccepted: parsed.malwareBazaarTermsAccepted ?? false,
          schedule: parsed.schedule ?? '0 3 * * *',
          endpointSecurityApproved: false,
          allowUnsignedDatabase: parsed.allowUnsignedDatabase === true,
        }
      }
      catch {
        // Fall through to defaults
      }
    }
    return {
      realtimeEnabled: true,
      watchedFolders: defaultFolders,
      quarantineOnDetect: true,
      malwareBazaarEnabled: false,
      malwareBazaarKeyConfigured: false,
      malwareBazaarTermsAccepted: false,
      schedule: '0 3 * * *',
      endpointSecurityApproved: false,
      allowUnsignedDatabase: false,
    }
  }

  private saveSettings(): void {
    const tmp = `${this.settingsFile}.${process.pid}.tmp`
    fs.writeFileSync(tmp, `${JSON.stringify(this.settings, null, 2)}\n`, { mode: 0o600 })
    fs.renameSync(tmp, this.settingsFile)
  }

  async start(): Promise<void> {
    await this.openEngine()
    if (this.settings.realtimeEnabled)
      this.startWatching()
    this.startEndpointSecurityPolling()
    // Beside the start, not in its way: macOS can take a while to answer.
    this.updateExtension().catch(err => console.error('The Endpoint Security extension was not updated:', err))
  }

  /**
   * Replace the extension the user approved with the newer one an updated app carries: macOS goes on
   * running the old one until the app asks. It needs no new approval, and a request that fails
   * leaves the old one in place and the update on offer in Settings.
   */
  private async updateExtension(): Promise<void> {
    if (!(await this.getEndpointSecurity()).canUpdate)
      return
    const { outcome } = await this.activateEndpointSecurity()
    if (outcome.status !== 'activated')
      console.error(`The Endpoint Security extension was not updated: ${outcome.status === 'failed' ? outcome.message || outcome.reason : outcome.status}`)
  }

  async stop(): Promise<void> {
    this.stopWatching()
    if (this.esTimer) {
      clearInterval(this.esTimer)
      this.esTimer = null
    }
    await this.engine.close()
  }

  /** Follow the Endpoint Security helper's event log from its current end. */
  private startEndpointSecurityPolling(): void {
    if (process.platform !== 'darwin' && !this.esOptions.forcePolling)
      return
    this.esReader = new HelperEventReader(this.esOptions.eventLog ?? ES_EVENT_LOG)
    this.esTimer = setInterval(() => this.pollEndpointSecurity(), this.esOptions.pollMs ?? 2_000)
    this.esTimer.unref?.()
  }

  /**
   * Fold new helper events into the app: a denial becomes a `blocked` watch event and a
   * notification, an infected file found on close is quarantined like an FSEvents detection, and a
   * deadline fallback is counted and kept so Settings can show it. Returns the events read.
   */
  pollEndpointSecurity(): HelperEvent[] {
    if (!this.esReader)
      this.esReader = new HelperEventReader(this.esOptions.eventLog ?? ES_EVENT_LOG)
    const events = this.esReader.read()
    for (const ev of events) {
      if (isDeadlineMiss(ev)) {
        this.esDeadlineMissCount++
        this.esDeadlineMisses.unshift(ev)
        if (this.esDeadlineMisses.length > 50)
          this.esDeadlineMisses.length = 50
      }
      else if (ev.verdict === 'denied') {
        this.esBlocked++
        const signature = ev.signature ?? 'Malware'
        this.recordWatchEvent({ path: ev.path, clean: false, signature, action: 'blocked' })
        this.onNotification?.(
          'Guardian blocked malware',
          `${signature} in ${path.basename(ev.path)} was stopped before it could ${ev.kind === 'auth_exec' ? 'run' : 'open'}.`,
        )
      }
      else if (ev.verdict === 'notify_infected' && ev.signature && fs.existsSync(ev.path)) {
        // FSEvents may already have quarantined it; only act on a file that is still there.
        this.handleWatchVerdict(ev.path, { outcome: 'infected', signature: ev.signature, source: 'clamav', severity: 'high' })
      }
    }
    return events
  }

  /** The extension's state, asked for at most once at a time and once every few seconds. */
  private extensionStatus(): Promise<ExtensionStatus> {
    const now = Date.now()
    if (!this.esExtensionCache || now - this.esExtensionCache.at >= ES_EXTENSION_CACHE_MS)
      this.esExtensionCache = { at: now, status: querySystemExtension(this.esOptions.listExtensions) }
    return this.esExtensionCache.status
  }

  /** The protection mode in force, why, and the helper's counters. */
  async getEndpointSecurity(): Promise<EndpointSecurityView & {
    blocked: number
    deadlineMisses: { total: number, recent: HelperEvent[] }
    closeScansDropped: number
  }> {
    const helper = readHelperStatus(this.esOptions.statusFile ?? ES_STATUS_FILE)
    const view = describeEndpointSecurity({
      extension: await this.extensionStatus(),
      helper,
      bundled: this.esOptions.bundled ?? isExtensionBundled(),
      bundledVersion: this.esOptions.bundledVersion ?? bundledExtensionVersion(),
    })
    return {
      ...view,
      blocked: Math.max(this.esBlocked, helper?.denied ?? 0),
      deadlineMisses: {
        // The helper counts every fallback since it started; the log only what this app saw.
        total: Math.max(this.esDeadlineMissCount, helper?.deadline_fallbacks ?? 0),
        recent: this.esDeadlineMisses.slice(0, 10),
      },
      // Written files the helper could not scan at close; each is still checked at its next open.
      closeScansDropped: helper?.notify_dropped ?? 0,
    }
  }

  /** Submit the activation request; macOS then asks the user to approve the extension. */
  async activateEndpointSecurity(): Promise<{ outcome: ActivationOutcome, endpointSecurity: Awaited<ReturnType<DesktopAgentService['getEndpointSecurity']>> }> {
    const outcome = await (this.esOptions.activate?.() ?? requestActivation({ libraryPath: this.esOptions.libraryPath }))
    this.esExtensionCache = null
    return { outcome, endpointSecurity: await this.getEndpointSecurity() }
  }

  /** Open the System Settings pane the app points the user to. */
  async openSystemSettings(target: 'endpoint-security' | 'full-disk-access'): Promise<{ url: string, opened: boolean }> {
    const url = target === 'endpoint-security' ? EXTENSIONS_SETTINGS_URL : FULL_DISK_ACCESS_SETTINGS_URL
    if (process.platform !== 'darwin')
      return { url, opened: false }
    const proc = Bun.spawn(['/usr/bin/open', url], { stdout: 'ignore', stderr: 'ignore', timeout: 10_000, killSignal: 'SIGKILL' })
    return { url, opened: await proc.exited === 0 }
  }

  /** Probe whether the process can read a TCC-protected directory on macOS (Full Disk Access). */
  checkFullDiskAccess(): { granted: boolean, settingsUrl: string } {
    if (process.platform !== 'darwin')
      return { granted: true, settingsUrl: FULL_DISK_ACCESS_SETTINGS_URL }
    try {
      const probePath = path.join(os.homedir(), 'Library', 'Safari')
      if (!fs.existsSync(probePath))
        return { granted: true, settingsUrl: FULL_DISK_ACCESS_SETTINGS_URL }
      fs.readdirSync(probePath)
      return { granted: true, settingsUrl: FULL_DISK_ACCESS_SETTINGS_URL }
    }
    catch {
      return { granted: false, settingsUrl: FULL_DISK_ACCESS_SETTINGS_URL }
    }
  }

  /** Current active real-time watcher backend (`zav-fsevents`, `fs-watch`, or `stopped`). */
  getWatchMode(): 'zav-fsevents' | 'fs-watch' | 'stopped' {
    return this.watchMode
  }

  /** Start recursive debounced watching on all existing configured folders. */
  startWatching(): void {
    this.stopWatching()
    if (this.engineError)
      return
    const existingDirs = this.settings.watchedFolders.filter(dir => fs.existsSync(dir))
    if (existingDirs.length === 0)
      return

    if (process.platform === 'darwin' && this.engine.hasNativeFfi()) {
      try {
        const policy = this.loadPolicy()
        // zav's watcher takes path prefixes, so it skips those itself; glob exclusions such as
        // **/node_modules/** are applied to its results below.
        const excludes = [
          this.quarantineDir,
          ...policy.exclusions.filter(e => !/[*?[]/.test(e)),
        ]
        const handle = this.engine.startNativeWatch({
          paths: existingDirs,
          excludes,
          debounceMs: this.debounceMs,
          latencyMs: 30,
          onResult: (event) => {
            if (!event.path || this.isExcludedFromWatch(event.path, policy))
              return
            const outcome = verdictOutcome(event)
            this.handleWatchVerdict(event.path, {
              outcome,
              signature: event.signature,
              source: 'clamav',
              severity: outcome === 'infected' ? 'high' : 'info',
            })
          },
        })
        if (handle) {
          this.nativeWatcher = handle
          this.nativeWatchedCount = existingDirs.length
          this.watchMode = 'zav-fsevents'
          return
        }
      }
      catch {
        // Fall back to fs.watch cleanly if native FSEvents could not initialize.
      }
    }

    const policy = this.loadPolicy()
    for (const dir of existingDirs) {
      try {
        this.watchers.push(watchFolder(dir, {
          debounceMs: this.debounceMs,
          skip: candidate => this.isExcludedFromWatch(candidate, policy),
          onChange: (changed) => { void this.inspectWatchedFile(changed) },
        }))
      }
      catch {
        // Folder may require Full Disk Access; skip cleanly without crashing.
      }
    }
    this.watchMode = this.watchers.length > 0 ? 'fs-watch' : 'stopped'
  }

  stopWatching(): void {
    if (this.nativeWatcher) {
      this.nativeWatcher.stop()
      this.nativeWatcher = null
      this.nativeWatchedCount = 0
    }
    for (const watcher of this.watchers)
      watcher.close()
    this.watchers = []
    this.watchMode = 'stopped'
  }

  /** Partial downloads, the quarantine itself, and what the policy excludes. */
  private isExcludedFromWatch(filePath: string, policy: GuardianPolicy): boolean {
    if (TEMP_DOWNLOAD_SUFFIXES.some(suffix => filePath.toLowerCase().endsWith(suffix)))
      return true
    if (filePath === this.quarantineDir || filePath.startsWith(`${this.quarantineDir}${path.sep}`))
      return true
    return shouldExcludePath(filePath, policy)
  }

  /**
   * Whether the user restored this exact file (same place, same bytes) over its detection. Such a
   * file is left alone until its contents change. Places are compared by their real path: a scan
   * can reach a file through a symlinked folder.
   */
  private restoredOverDetection(filePath: string): boolean {
    const resolved = realPath(filePath)
    const restored = this.quarantine.list('restored').filter(r => r.restoreOverride && realPath(r.originalPath) === resolved)
    if (restored.length === 0)
      return false
    let digest: string
    try {
      digest = createHash('sha256').update(fs.readFileSync(resolved)).digest('hex')
    }
    catch {
      return false
    }
    return restored.some(r => r.sha256 === digest)
  }

  private handleWatchVerdict(
    filePath: string,
    verdict: { outcome: ScanOutcome, signature: string | null, source: DetectionSource, severity: Severity },
  ): void {
    let action: WatchEventEntry['action'] = verdict.outcome === 'clean' ? 'clean' : 'unscanned'

    if (verdict.outcome === 'infected' && verdict.signature && this.restoredOverDetection(filePath)) {
      action = 'allowed'
    }
    else if (verdict.outcome === 'infected' && verdict.signature) {
      if (this.settings.quarantineOnDetect && fs.existsSync(filePath)) {
        try {
          this.quarantine.quarantineFile(filePath, {
            signature: verdict.signature,
            source: verdict.source,
            severity: verdict.severity,
          })
          action = 'quarantined'
        }
        catch {
          action = 'reported'
        }
      }
      else {
        action = 'reported'
      }
      this.onNotification?.(
        'Guardian blocked malware',
        `${verdict.signature} detected in ${path.basename(filePath)} (${action}).`,
      )
    }

    this.recordWatchEvent({ path: filePath, clean: verdict.outcome === 'clean', signature: verdict.signature, action })
  }

  private recordWatchEvent(entry: Omit<WatchEventEntry, 'id' | 'occurredAt'>): void {
    this.watchEvents.unshift({ id: crypto.randomUUID(), occurredAt: new Date().toISOString(), ...entry })
    if (this.watchEvents.length > 200)
      this.watchEvents.length = 200
  }

  private async inspectWatchedFile(filePath: string): Promise<void> {
    if (!fs.existsSync(filePath))
      return
    let stat: fs.Stats
    try {
      stat = fs.lstatSync(filePath)
    }
    catch {
      return
    }
    if (!stat.isFile())
      return

    const verdict = await this.engine.scanFile(filePath)
    this.handleWatchVerdict(filePath, verdict)
  }

  /**
   * Scan `targets`, or the watched folders. A detection that could not be quarantined, or that the
   * user restored before, keeps the action `reported`; `notQuarantined` has the reason for the first.
   */
  async runScan(targets: string[], options: { quarantine?: boolean } = {}): Promise<ScanReport & { notQuarantined: QuarantineFailure[] }> {
    await this.opening
    if (this.engineError)
      throw new EngineUnavailableError(`Nothing was scanned: ${this.degradedReason()}`)
    const resolvedTargets = targets.length > 0 ? targets : this.settings.watchedFolders.filter(f => fs.existsSync(f))
    this.scanProgress = {
      state: 'scanning',
      target: resolvedTargets.join(', '),
      filesScanned: 0,
      bytesScanned: 0,
      currentPath: null,
      error: null,
    }
    try {
      const report = await this.engine.scanPaths(resolvedTargets, {
        trigger: 'manual',
        onProgress: (p) => {
          this.scanProgress.filesScanned = p.filesScanned
          this.scanProgress.bytesScanned = p.bytesScanned
          this.scanProgress.currentPath = p.currentPath
        },
      })
      const notQuarantined = options.quarantine ?? this.settings.quarantineOnDetect
        ? quarantineDetections(this.quarantine, report, { skip: file => this.restoredOverDetection(file) })
        : []
      this.scanHistory.unshift(report)
      if (this.scanHistory.length > 50)
        this.scanHistory.length = 50
      this.scanProgress.state = 'idle'
      return { ...report, notQuarantined }
    }
    catch (err) {
      this.scanProgress.state = 'error'
      this.scanProgress.error = err instanceof Error ? err.message : String(err)
      throw err
    }
  }

  async getStatus() {
    // Until the database is loaded there is no telling whether detection is on.
    await this.opening
    const fda = this.checkFullDiskAccess()
    const heldThreats = this.quarantine.list('held').length
    const lastScan = this.scanHistory[0] ?? null
    // An engine that does not answer must not take the whole status with it.
    const engineVersion = await this.engine.version().catch(() => null)
    const coverage = this.engine.coverage()
    const signaturesUpdatedAt = this.signaturesUpdatedAt()
    const signatureAgeMinutes = signaturesUpdatedAt
      ? Math.max(0, Math.floor((Date.now() - Date.parse(signaturesUpdatedAt)) / 60_000))
      : null

    const policyError = this.policyError()
    let trayState: TrayIconState = 'protected'
    if (this.scanProgress.state === 'scanning')
      trayState = 'scanning'
    else if (!this.settings.realtimeEnabled || this.watchedFolderCount() === 0 || !fda.granted || heldThreats > 0 || coverage.mode === 'baseline' || engineVersion === null || policyError)
      trayState = 'attention'

    const enrolled = loadEnrolmentConfig(this.enrolmentFile)
    const es = await this.getEndpointSecurity()
    return {
      app: 'Guardian',
      ok: true,
      hostname: os.hostname(),
      engineVersion,
      trayState,
      protection: {
        coverage: coverage.mode,
        degradedReason: this.degradedReason() ?? (engineVersion === null ? 'the engine does not answer' : null),
        unsignedDatabase: this.engine.unsignedDatabasePath(),
        policyError,
        realtimeEnabled: this.settings.realtimeEnabled,
        watchingCount: this.watchedFolderCount(),
        fullDiskAccessGranted: fda.granted,
        fullDiskAccessSettingsUrl: fda.settingsUrl,
        blockingMode: es.mode,
        endpointSecurityNote: es.note,
        endpointSecurity: {
          extensionState: es.extension.state,
          helperState: es.helper?.state ?? null,
          helperFresh: es.helperFresh,
          canActivate: es.canActivate,
          canUpdate: es.canUpdate,
          needsApproval: es.needsApproval,
          blocked: es.blocked,
          deadlineMisses: es.deadlineMisses.total,
          closeScansDropped: es.closeScansDropped,
        },
      },
      signatures: {
        updatedAt: signaturesUpdatedAt,
        ageMinutes: signatureAgeMinutes,
        fresh: signatureAgeMinutes !== null && signatureAgeMinutes < 24 * 60,
      },
      lastScan: lastScan
        ? {
            finishedAt: lastScan.finishedAt,
            files: lastScan.files,
            infected: lastScan.infected,
            target: lastScan.target,
          }
        : null,
      scanProgress: this.scanProgress,
      threats: {
        quarantinedHeld: heldThreats,
        recentDetections: this.watchEvents.filter(e => DETECTION_ACTIONS.has(e.action)).length,
      },
      enrolled: enrolled ? { serverUrl: enrolled.serverUrl, hostName: enrolled.hostName } : null,
    }
  }

  /** Folders being watched now, by either backend. */
  private watchedFolderCount(): number {
    return this.nativeWatcher ? this.nativeWatchedCount : this.watchers.length
  }

  getWatchState() {
    return {
      enabled: this.settings.realtimeEnabled,
      watchedFolders: this.settings.watchedFolders,
      activeWatchers: this.watchedFolderCount(),
      events: this.watchEvents,
    }
  }

  setRealtimeEnabled(enabled: boolean) {
    this.settings.realtimeEnabled = enabled
    this.saveSettings()
    if (enabled)
      this.startWatching()
    else
      this.stopWatching()
    return this.getWatchState()
  }

  setWatchedFolders(folders: string[]) {
    this.settings.watchedFolders = folders.map(f => path.resolve(f))
    this.saveSettings()
    if (this.settings.realtimeEnabled)
      this.startWatching()
    return this.getWatchState()
  }

  listQuarantine() {
    return this.quarantine.list()
  }

  async restoreQuarantine(id: string, options: { overrideSignature?: boolean, reason?: string }) {
    return this.quarantine.restore(id, {
      overrideSignature: options.overrideSignature,
      reason: options.reason,
      restoredBy: 'desktop-user',
      rescan: bytes => this.engine.restoreVerdict(bytes),
    })
  }

  deleteQuarantine(id: string, reason?: string) {
    return this.quarantine.remove(id, { deletedBy: 'desktop-user', reason })
  }

  async runHostChecks(deep = false): Promise<HostCheckReport> {
    this.lastHostReport = await this.engine.runHostChecks({ deep })
    return this.lastHostReport
  }

  async runVulnerabilitiesAudit(): Promise<CveAuditReport> {
    this.lastCveReport = await this.engine.runCveAudit()
    return this.lastCveReport
  }

  /**
   * When the loaded signature database was last written, or null without one. The database is
   * built outside the agent, so its file is the only honest record of its age.
   */
  private signaturesUpdatedAt(): string | null {
    const db = this.engine.loadedDatabasePath()
    if (!db)
      return null
    try {
      return fs.statSync(db).mtime.toISOString()
    }
    catch {
      return null
    }
  }

  /**
   * Reload the signature database from disk, so a newer one built since the agent started is
   * picked up, or the first one put in place since. This agent does not download signatures, so it
   * says what it loaded and when that was built, and never that the signatures are up to date.
   */
  async checkUpdates(): Promise<{ status: 'reloaded' | 'no-database', updatedAt: string | null, message: string }> {
    if (this.engine.loadedDatabasePath())
      await this.engine.reload()
    else
      await this.replaceEngine()
    if (!this.engine.loadedDatabasePath())
      return { status: 'no-database', updatedAt: null, message: `No signature database is loaded: ${this.degradedReason() ?? 'the engine has none'}` }
    const updatedAt = this.signaturesUpdatedAt()
    return { status: 'reloaded', updatedAt, message: `Reloaded the signature database, built ${updatedAt ? BUILT_AT.format(new Date(updatedAt)) : 'at an unknown time'}.` }
  }

  async getSettings() {
    this.settings.endpointSecurityApproved = (await this.extensionStatus()).state === 'enabled'
    return {
      settings: this.settings,
      policy: this.loadPolicy(),
      enrolled: this.publicEnrolment(),
    }
  }

  /**
   * The enrolment as the window may see it. The stored record also holds the host's bearer
   * credential, which only the agent's own server calls use; it never leaves this process.
   */
  publicEnrolment(): { serverUrl: string, hostId: number, hostName: string, nodeId: string, enrolledAt: string, feedKeyPinned: boolean } | null {
    const stored = loadEnrolmentConfig(this.enrolmentFile)
    if (!stored)
      return null
    return {
      serverUrl: stored.serverUrl,
      hostId: stored.hostId,
      hostName: stored.hostName,
      nodeId: stored.nodeId,
      enrolledAt: stored.enrolledAt,
      feedKeyPinned: Boolean(stored.feedKey),
    }
  }

  /** The stored MalwareBazaar key, kept apart from the settings so it never reaches the window. */
  private get malwareBazaarKeyFile(): string {
    return path.join(this.dataDir, 'malwarebazaar.key')
  }

  private storeMalwareBazaarKey(key: string): void {
    const tmp = `${this.malwareBazaarKeyFile}.${process.pid}.tmp`
    fs.writeFileSync(tmp, `${key}\n`, { mode: 0o600 })
    fs.renameSync(tmp, this.malwareBazaarKeyFile)
  }

  /** Throws, changing nothing, when the patch or the stored policy it would be written into is not valid. */
  async updateSettings(patch: Partial<DesktopSettings> & { malwareBazaarApiKey?: string }) {
    let policy: GuardianPolicy
    try {
      policy = this.readPolicyFile() ?? defaultPolicy('desktop')
    }
    catch (err) {
      // Saving over it would replace the user's exclusions with the defaults.
      throw new DesktopSettingsError(`Fix or remove ${this.policyFile} first. It is not a valid policy: ${err instanceof Error ? err.message : String(err)}`)
    }
    if (patch.schedule !== undefined)
      policy.schedule = patch.schedule
    const policyErrors = validatePolicy(policy)
    if (policyErrors.length > 0)
      throw new DesktopSettingsError(policyErrors.join('; '))
    const unsignedChanges = patch.allowUnsignedDatabase !== undefined && patch.allowUnsignedDatabase !== this.settings.allowUnsignedDatabase
    if (unsignedChanges && this.scanProgress.state === 'scanning')
      throw new DesktopSettingsError('Wait for the scan to finish, then change which signature databases are accepted.')
    const newKey = patch.malwareBazaarApiKey?.trim()
    if (patch.malwareBazaarEnabled) {
      const hasKey = Boolean(newKey) || fs.existsSync(this.malwareBazaarKeyFile)
      const accepted = patch.malwareBazaarTermsAccepted ?? this.settings.malwareBazaarTermsAccepted
      if (!hasKey || !accepted)
        throw new DesktopSettingsError('MalwareBazaar requires your own API key and acceptance of non-commercial terms.')
      this.settings.malwareBazaarTermsAccepted = true
    }
    if (newKey)
      this.storeMalwareBazaarKey(newKey)
    this.settings.malwareBazaarKeyConfigured = fs.existsSync(this.malwareBazaarKeyFile)
    if (patch.malwareBazaarEnabled !== undefined)
      this.settings.malwareBazaarEnabled = patch.malwareBazaarEnabled
    if (patch.quarantineOnDetect !== undefined)
      this.settings.quarantineOnDetect = patch.quarantineOnDetect
    if (unsignedChanges)
      this.settings.allowUnsignedDatabase = patch.allowUnsignedDatabase === true
    if (patch.schedule !== undefined)
      this.settings.schedule = patch.schedule
    if (patch.realtimeEnabled !== undefined)
      this.setRealtimeEnabled(patch.realtimeEnabled)
    else
      this.saveSettings()

    policy.schedule = this.settings.schedule
    savePolicyToFile(this.policyFile, policy)
    if (unsignedChanges)
      await this.replaceEngine()
    return this.getSettings()
  }

  async enrolWithServer(serverUrl: string, token: string, hostName?: string) {
    // The app offers no plaintext override: a server it enrols with is https, or on this Mac.
    const api = new GuardianApiClient({ baseUrl: enrolmentServerUrl(serverUrl), fetchImpl: this.fetchImpl })
    const name = hostName?.trim() || os.hostname()
    const res = await api.enrol({
      token,
      name,
      platform: process.platform === 'darwin' ? 'macos' : 'linux',
      role: 'desktop',
      agentVersion: GUARDIAN_VERSION,
    })
    saveEnrolmentConfig(this.enrolmentFile, {
      serverUrl: api.baseUrl,
      hostId: res.hostId,
      hostName: name,
      nodeId: res.nodeId,
      credential: res.credential,
      feedKey: res.feedKey,
      enrolledAt: new Date().toISOString(),
    })
    return { hostId: res.hostId, nodeId: res.nodeId, serverUrl: api.baseUrl, hostName: name }
  }

  getScans(): ScanReport[] {
    return this.scanHistory
  }

  getScanProgress() {
    return this.scanProgress
  }

  getLastReports(): { host: HostCheckReport | null, cve: CveAuditReport | null } {
    return { host: this.lastHostReport, cve: this.lastCveReport }
  }
}

export type { DetectionReport }
