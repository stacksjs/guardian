/**
 * Pure Guardian CLI command implementations backed by `@guardian/core`.
 *
 * Shared between the standalone `guardian` binary (`packages/cli/bin/guardian.ts`) and the
 * Stacks `buddy guardian:*` commands (`app/Commands/Guardian.ts`) so both emit identical JSON
 * and exit codes on the same inputs.
 */
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import {
  type CveAuditReport,
  type DetectionReport,
  EngineClient,
  type EngineClientOptions,
  EngineUnavailableError,
  EnrolmentUrlError,
  GuardianApiClient,
  type HostCheckReport,
  type HostPlatform,
  type HostRole,
  QuarantineStore,
  ReportSpool,
  type SpoolPayload,
  SEVERITIES,
  type SarifLog,
  type ScanReport,
  type Severity,
  createScanReport,
  cveExposuresToCycloneDxVex,
  detectionsToSarif,
  enrolmentServerUrl,
  exitCodeForSeverity,
  isReportRejected,
  findingsToSarif,
  GUARDIAN_VERSION,
  loadEnrolmentConfig,
  loadPolicyFromFile,
  maxSeverity,
  saveEnrolmentConfig,
  severityRank,
  ZavToolError,
} from '@guardian/core'
import { claimDaemonInstance, DaemonRunningError, type ProcessStartedAt, runningDaemon, stopDaemonInstance } from './daemon-instance'
import { GuardianDaemonAgent } from './daemon-loop'
import { type HostFeedResult, feedInstallPath, updateHostFeeds } from './feeds'
import { hostPolicyFiles, loadHostPolicy, resolveHostPolicy } from './host-policy'
import { activateDaemonService, deactivateDaemonService, installDaemonService, runServiceCommand as runServiceCommandDefault, type ServiceCommandRunner, uninstallDaemonService } from './service'

export interface CliContext {
  dataDir?: string
  engineOptions?: EngineClientOptions
  fetchImpl?: typeof fetch
  stdout?: (line: string) => void
  stderr?: (line: string) => void
  /**
   * Shows one line of progress in place of the last, or clears it with null. Set only when
   * stderr is a terminal: piped or logged output gets no progress at all.
   */
  progress?: (line: string | null) => void
  /** The environment to read; defaults to `process.env`. */
  env?: Record<string, string | undefined>
  /** Reads standard input to its end; defaults to reading `process.stdin`. */
  readStdin?: () => Promise<string>
  /** How to ask when a process started, for telling the daemon from a process reusing its pid. */
  processStartedAt?: ProcessStartedAt
  /** How `daemon stop` signals the daemon; defaults to SIGTERM. */
  signalDaemon?: (pid: number) => void
  /** Runs launchctl and systemctl for `daemon install` and `uninstall`. */
  runServiceCommand?: ServiceCommandRunner
}

/** The variable `guardian enrol` reads its token from when none is given otherwise. */
export const ENROLMENT_TOKEN_ENV = 'GUARDIAN_ENROLMENT_TOKEN'

async function readProcessStdin(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin)
    chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
}

export interface CommandResult<T = unknown> {
  exitCode: 0 | 1 | 2 | 3 | 4
  data: T
  humanText: string
}

/**
 * The result of a command that could not do what was asked: `--json` prints `{ "error": ... }`
 * and text output says so on stderr, both with exit code 4.
 */
export function commandError<T extends object = Record<never, never>>(message: string, extra?: T): CommandResult<T & { error: string }> {
  return { exitCode: 4, data: { ...(extra ?? {} as T), error: message }, humanText: `Error: ${message}` }
}

/**
 * Whether a result reports a command that could not run, as opposed to one that ran and found
 * something: an error result names its error at the top of its data.
 */
export function isCommandError(result: CommandResult): boolean {
  const data = result.data as { error?: unknown } | null
  return result.exitCode === 4 && typeof data === 'object' && data !== null && typeof data.error === 'string'
}

/**
 * Write a result the way both CLIs print it, and return its exit code. `--json` puts the data on
 * stdout, an error included, so a script reads one document either way; text output puts an error
 * on stderr and anything else on stdout.
 */
export function writeCommandResult(result: CommandResult, json: boolean, ctx: Pick<CliContext, 'stdout' | 'stderr'>): CommandResult['exitCode'] {
  if (json)
    ctx.stdout?.(JSON.stringify(result.data, null, 2))
  else if (result.humanText)
    (isCommandError(result) ? ctx.stderr : ctx.stdout)?.(result.humanText)
  return result.exitCode
}

/** The context both CLIs run commands with: lines to this process's stdout and stderr. */
export function processCliContext(ctx: CliContext = {}): CliContext {
  return {
    stdout: line => process.stdout.write(`${line}\n`),
    stderr: line => process.stderr.write(`${line}\n`),
    // Carriage return and erase-line, so each update replaces the last on the same line.
    ...(process.stderr.isTTY ? { progress: (line: string | null) => process.stderr.write(line === null ? '\r\x1B[2K' : `\r\x1B[2K${line.slice(0, Math.max(20, (process.stderr.columns || 80) - 1))}`) } : {}),
    ...ctx,
  }
}

/** How often scan progress is redrawn: often enough to look live, rarely enough to cost nothing. */
const PROGRESS_INTERVAL_MS = 100

export function resolveDataDir(ctx: CliContext = {}): string {
  return path.resolve(ctx.dataDir ?? process.env.GUARDIAN_DATA_DIR ?? path.join(os.homedir(), '.guardian'))
}

function resolvePaths(ctx: CliContext) {
  const dir = resolveDataDir(ctx)
  return {
    dir,
    enrolmentFile: path.join(dir, 'enrolment.json'),
    policyFile: path.join(dir, 'policy.json'),
    quarantineDir: path.join(dir, 'quarantine'),
    feedsDir: path.join(dir, 'feeds'),
    spoolDir: path.join(dir, 'spool'),
    pidFile: path.join(dir, 'daemon.pid'),
  }
}

type ReportDelivery<T> =
  | { status: 'sent', result: T }
  | { status: 'queued' }
  | { status: 'failed', error: string }

/**
 * Send a report to the server, or queue it in the offline spool when the server cannot be
 * reached, so it is sent later. A report the server refuses is not queued, since sending it
 * again cannot succeed: it comes back as failed, as does one the spool cannot take.
 */
async function deliverReport<T>(
  paths: { spoolDir: string },
  payload: SpoolPayload,
  idempotencyKey: string | undefined,
  send: () => Promise<T>,
): Promise<ReportDelivery<T>> {
  try {
    return { status: 'sent', result: await send() }
  }
  catch (err) {
    if (isReportRejected(err))
      return { status: 'failed', error: `the server refused the report: ${err.message}` }
    try {
      new ReportSpool(paths.spoolDir).enqueue(payload, idempotencyKey)
      return { status: 'queued' }
    }
    catch (spoolErr) {
      return { status: 'failed', error: spoolErr instanceof Error ? spoolErr.message : String(spoolErr) }
    }
  }
}

/** What `--json` output says about a report: sent, queued offline, or not delivered and why. */
function deliveryData(delivery: ReportDelivery<unknown>): { status: ReportDelivery<unknown>['status'], error?: string } {
  return delivery.status === 'failed' ? { status: 'failed', error: delivery.error } : { status: delivery.status }
}

/** The line a command prints about its report, or null when it sent none. */
function deliveryLine(delivery: ReportDelivery<unknown> | undefined): string | null {
  if (!delivery || delivery.status === 'sent')
    return null
  return delivery.status === 'queued'
    ? 'Reported:   queued offline; it is sent once the server can be reached'
    : `Reported:   not delivered: ${delivery.error}`
}

/** The --min-severity given, or null when it names no severity. */
function parseMinSeverity(value?: string): Severity | null {
  if (!value)
    return 'info'
  const lower = value.toLowerCase()
  return SEVERITIES.includes(lower as Severity) ? lower as Severity : null
}

const NOT_ENROLLED_FOR_REPORT = '--report requires an enrolled host. Run `guardian enrol <server> <token>` first.'

function minSeverityError(value: string | undefined): CommandResult<{ error: string }> {
  return commandError(`--min-severity "${value}" is not a severity; use one of ${SEVERITIES.join(', ')}.`)
}

function formatBytes(bytes: number): string {
  if (bytes < 1024)
    return `${bytes} B`
  if (bytes < 1024 * 1024)
    return `${(bytes / 1024).toFixed(1)} KiB`
  if (bytes < 1024 * 1024 * 1024)
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`
}

function currentPlatform(): HostPlatform {
  if (process.platform === 'darwin')
    return 'macos'
  if (process.platform === 'win32')
    return 'windows'
  return 'linux'
}

export interface ScanCommandOptions {
  json?: boolean
  format?: 'text' | 'json' | 'sarif'
  minSeverity?: string
  exclude?: string | string[]
  report?: boolean
  quarantine?: boolean
  socket?: string
  db?: string
  /** Optional injected bytes when scanning stdin (`-`) in tests. */
  stdinBytes?: Uint8Array
}

export async function runScanCommand<TOpts extends ScanCommandOptions = ScanCommandOptions>(
  targets: string[],
  options: TOpts = {} as TOpts,
  ctx: CliContext = {},
): Promise<CommandResult<TOpts extends { format: 'sarif' } ? SarifLog : ScanReport & { reported?: { created: number, replayed: number, spooled?: boolean } }>> {
  if (targets.length === 0)
    return commandError('provide at least one path to scan.') as any

  const paths = resolvePaths(ctx)
  const minSev = parseMinSeverity(options.minSeverity)
  if (minSev === null)
    return minSeverityError(options.minSeverity) as any
  // Checked before anything is scanned or quarantined, so a host that cannot report changes nothing.
  const enrolled = options.report ? loadEnrolmentConfig(paths.enrolmentFile) : null
  if (options.report && !enrolled)
    return commandError(NOT_ENROLLED_FOR_REPORT) as any
  const exclusions = Array.isArray(options.exclude)
    ? options.exclude
    : options.exclude ? [options.exclude] : []
  const { policy, problem: policyProblem } = resolveHostPolicy(paths.dir)
  if (policyProblem)
    ctx.stderr?.(`Warning: ${policyProblem}.`)

  const engine = new EngineClient({
    ...ctx.engineOptions,
    socketPath: options.socket ?? ctx.engineOptions?.socketPath,
    dbPath: options.db ?? ctx.engineOptions?.dbPath,
    policy,
  })
  try {
    await engine.open()
  }
  catch (err) {
    if (!(err instanceof EngineUnavailableError))
      throw err
    return commandError(err.message) as any
  }
  const coverage = engine.coverage()
  if (coverage.mode === 'baseline' && ctx.stderr)
    ctx.stderr(`Warning: scanning with the EICAR test signature only, which detects no real malware: ${coverage.degradedReason}.`)

  try {
    const isStdin = targets.length === 1 && targets[0] === '-'
    let report: ScanReport

    if (isStdin) {
      const startedAt = new Date().toISOString()
      const rawBytes = options.stdinBytes ?? new Uint8Array(await Bun.stdin.arrayBuffer())
      const verdict = await engine.scanBuffer(rawBytes)
      const sha256 = new Bun.CryptoHasher('sha256').update(rawBytes).digest('hex')
      const detections: DetectionReport[] = verdict.clean
        ? []
        : [{
            path: '<stdin>',
            signature: verdict.signature ?? 'Unknown.Signature',
            source: verdict.source,
            severity: 'high',
            sha256,
            action: 'reported',
          }]
      report = createScanReport({
        target: '<stdin>',
        trigger: 'manual',
        startedAt,
        finishedAt: new Date().toISOString(),
        files: 1,
        bytes: rawBytes.byteLength,
        limited: 0,
        errors: 0,
        engineVersion: await engine.version(),
        detections,
      })
    }
    else {
      const progress = options.json ? undefined : ctx.progress
      let drawnAt = 0
      try {
        report = await engine.scanPaths(targets, {
          exclude: exclusions,
          policy,
          onProgress: progress
            ? (p) => {
                const now = Date.now()
                if (now - drawnAt < PROGRESS_INTERVAL_MS)
                  return
                drawnAt = now
                progress(`Scanning: ${p.filesScanned} file(s), ${formatBytes(p.bytesScanned)} (${path.basename(p.currentPath)})`)
              }
            : undefined,
        })
      }
      finally {
        if (drawnAt > 0)
          progress?.(null)
      }
    }

    if (options.quarantine && report.detections.length > 0) {
      const store = new QuarantineStore(paths.quarantineDir)
      for (const det of report.detections) {
        if (fs.existsSync(det.path)) {
          const rec = store.quarantineFile(det.path, {
            signature: det.signature,
            source: det.source,
            severity: det.severity,
          })
          det.action = 'quarantined'
          det.quarantine = {
            storedAt: rec.storedPath,
            originalPath: rec.originalPath,
            size: rec.size,
          }
        }
      }
    }

    let reported: { created: number, replayed: number, spooled?: boolean, error?: string } | undefined
    let delivery: ReportDelivery<{ created: number, replayed: number }> | undefined
    if (enrolled) {
      const api = new GuardianApiClient({
        baseUrl: enrolled.serverUrl,
        credential: enrolled.credential,
        fetchImpl: ctx.fetchImpl,
      })
      delivery = await deliverReport(paths, { kind: 'scans', scans: [report] }, report.scanKey, () => api.ingestScans([report]))
      reported = delivery.status === 'sent'
        ? delivery.result
        : delivery.status === 'queued'
          ? { created: 0, replayed: 0, spooled: true }
          : { created: 0, replayed: 0, error: delivery.error }
    }

    const matchingDetections = report.detections.filter(d => severityRank(d.severity) >= severityRank(minSev))
    const worst = maxSeverity(matchingDetections.map(d => d.severity))
    // A report that was asked for and not delivered is an error, whatever the scan found. So is a
    // file that could not be read when nothing was found, since the scan cannot call it clean; a
    // detection's severity still says more than the error does.
    const exitCode = delivery?.status === 'failed' ? 4 : exitCodeForSeverity(worst, report.errors > 0 && worst === null)

    if (options.format === 'sarif') {
      if (delivery?.status === 'failed')
        ctx.stderr?.(`Error: the scan report was not delivered: ${delivery.error}`)
      const sarif = detectionsToSarif(matchingDetections)
      return {
        exitCode,
        data: sarif as any,
        humanText: JSON.stringify(sarif, null, 2),
      }
    }

    const lines = [
      `Target:     ${report.target}`,
      `Files:      ${report.files} scanned (${formatBytes(report.bytes)}), ${report.infected} infected, ${report.limited} limited, ${report.errors} errors`,
    ]
    if (matchingDetections.length > 0) {
      lines.push('', 'Detections:')
      for (const d of matchingDetections) {
        const container = d.containerPath ? ` [${d.containerPath}]` : ''
        lines.push(`  [${d.severity.toUpperCase()}] ${d.signature} (${d.source}) -> ${d.path}${container} (${d.action})`)
      }
    }
    else {
      lines.push('Result:     Clean')
    }
    if (delivery?.status === 'sent')
      lines.push(`Reported:   ${delivery.result.created} created, ${delivery.result.replayed} replayed`)
    else if (delivery)
      lines.push(deliveryLine(delivery)!)

    return {
      exitCode,
      data: (reported ? { ...report, reported } : report) as any,
      humanText: lines.join('\n'),
    }
  }
  finally {
    await engine.close()
  }
}

export interface WatchCommandOptions {
  json?: boolean
  quarantine?: boolean
  report?: boolean
  exclude?: string | string[]
  debounceMs?: number
  signal?: AbortSignal
  maxEvents?: number
}

export async function runWatchCommand(
  targets: string[],
  options: WatchCommandOptions = {},
  ctx: CliContext = {},
): Promise<CommandResult<WatchResult>> {
  const empty = (): WatchResult => ({ watchedPaths: [], eventsProcessed: 0, detections: [] })
  if (targets.length === 0)
    return commandError('provide at least one directory to watch.', empty())

  const resolvedTargets = targets.map(t => path.resolve(t))
  const missing = resolvedTargets.filter(dir => !fs.statSync(dir, { throwIfNoEntry: false })?.isDirectory())
  if (missing.length > 0)
    return commandError(`not a directory: ${missing.join(', ')}`, empty())

  const paths = resolvePaths(ctx)
  const enrolled = options.report ? loadEnrolmentConfig(paths.enrolmentFile) : null
  if (options.report && !enrolled)
    return commandError(NOT_ENROLLED_FOR_REPORT, empty())
  const api = enrolled ? new GuardianApiClient({ baseUrl: enrolled.serverUrl, credential: enrolled.credential, fetchImpl: ctx.fetchImpl }) : null

  const { policy, problem: policyProblem } = resolveHostPolicy(paths.dir)
  if (policyProblem)
    ctx.stderr?.(`Warning: ${policyProblem}.`)
  const exclusions = Array.isArray(options.exclude)
    ? options.exclude
    : options.exclude ? [options.exclude] : []
  const engine = new EngineClient({ ...ctx.engineOptions, policy })
  try {
    await engine.open()
  }
  catch (err) {
    if (!(err instanceof EngineUnavailableError))
      throw err
    return commandError(err.message, empty())
  }

  const detections: DetectionReport[] = []
  const reported = { sent: 0, queued: 0, failed: 0 }
  let eventsProcessed = 0
  const watchers: fs.FSWatcher[] = []
  const timers = new Map<string, ReturnType<typeof setTimeout>>()
  const debounceMs = options.debounceMs ?? 120

  const finish = () => {
    for (const timer of timers.values())
      clearTimeout(timer)
    timers.clear()
    for (const w of watchers)
      w.close()
  }

  await new Promise<void>((resolve) => {
    const done = () => {
      finish()
      resolve()
    }

    if (options.signal) {
      if (options.signal.aborted) {
        done()
        return
      }
      options.signal.addEventListener('abort', done, { once: true })
    }

    for (const dir of resolvedTargets) {
      if (!fs.existsSync(dir))
        continue
      const watcher = fs.watch(dir, { recursive: process.platform === 'darwin' || process.platform === 'win32' }, (_event, filename) => {
        if (!filename)
          return
        const fullPath = path.join(dir, String(filename))
        const prev = timers.get(fullPath)
        if (prev)
          clearTimeout(prev)
        timers.set(fullPath, setTimeout(async () => {
          timers.delete(fullPath)
          if (!fs.existsSync(fullPath))
            return
          let stat: fs.Stats
          try {
            stat = fs.lstatSync(fullPath)
          }
          catch {
            return
          }
          if (!stat.isFile())
            return

          const report = await engine.scanPaths([fullPath], { trigger: 'realtime', exclude: exclusions, policy })
          eventsProcessed++
          if (report.detections.length > 0) {
            if (options.quarantine) {
              const store = new QuarantineStore(paths.quarantineDir)
              for (const det of report.detections) {
                if (fs.existsSync(det.path)) {
                  const rec = store.quarantineFile(det.path, {
                    signature: det.signature,
                    source: det.source,
                    severity: det.severity,
                  })
                  det.action = 'quarantined'
                  det.quarantine = { storedAt: rec.storedPath, originalPath: rec.originalPath, size: rec.size }
                }
              }
            }
            detections.push(...report.detections)
            // Scans that found something are reported; a clean file event is not, since every
            // save in a watched folder would otherwise be a request to the server.
            if (api) {
              const delivery = await deliverReport(paths, { kind: 'scans', scans: [report] }, report.scanKey, () => api.ingestScans([report]))
              reported[delivery.status === 'sent' ? 'sent' : delivery.status]++
              if (delivery.status === 'failed')
                ctx.stderr?.(`Error: the report for ${fullPath} was not delivered: ${delivery.error}`)
            }
          }

          if (options.json)
            ctx.stdout?.(JSON.stringify({ event: 'scan', path: fullPath, detections: report.detections }))
          else if (report.detections.length > 0)
            ctx.stdout?.(`[DETECTED] ${fullPath}: ${report.detections.map(d => d.signature).join(', ')}`)

          if (options.maxEvents && eventsProcessed >= options.maxEvents)
            done()
        }, debounceMs))
      })
      watchers.push(watcher)
    }

    if (watchers.length === 0)
      done()
  })

  await engine.close()
  const worst = maxSeverity(detections.map(d => d.severity))
  const reportLine = api ? ` Reported ${reported.sent}, queued ${reported.queued} offline, ${reported.failed} not delivered.` : ''
  return {
    // A detection that was to be reported and was not is an error, as it is for a scan.
    exitCode: reported.failed > 0 ? 4 : exitCodeForSeverity(worst),
    data: { watchedPaths: resolvedTargets, eventsProcessed, detections, ...(api ? { reported } : {}) },
    humanText: `Watched ${resolvedTargets.join(', ')}: ${eventsProcessed} event(s), ${detections.length} detection(s).${reportLine}`,
  }
}

export interface WatchResult {
  watchedPaths: string[]
  eventsProcessed: number
  detections: DetectionReport[]
  /** With --report: the detections sent, queued offline, and refused. */
  reported?: { sent: number, queued: number, failed: number }
}

export interface HostCommandOptions {
  json?: boolean
  format?: 'text' | 'json' | 'sarif'
  deep?: boolean
  minSeverity?: string
  report?: boolean
}

export async function runHostCommand(
  options: HostCommandOptions = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const minSev = parseMinSeverity(options.minSeverity)
  if (minSev === null)
    return minSeverityError(options.minSeverity)
  const enrolled = options.report ? loadEnrolmentConfig(paths.enrolmentFile) : null
  if (options.report && !enrolled)
    return commandError(NOT_ENROLLED_FOR_REPORT)
  const engine = new EngineClient(ctx.engineOptions)
  let report: HostCheckReport
  try {
    report = await engine.runHostChecks({ deep: options.deep })
  }
  catch (err) {
    if (err instanceof ZavToolError)
      return { exitCode: 4, data: { error: err.message, failure: err.failure }, humanText: `Error: host checks did not run: ${err.message}` }
    throw err
  }
  const filtered = report.findings.filter(f => severityRank(f.severity) >= severityRank(minSev))

  let delivery: ReportDelivery<unknown> | undefined
  if (enrolled) {
    const api = new GuardianApiClient({
      baseUrl: enrolled.serverUrl,
      credential: enrolled.credential,
      fetchImpl: ctx.fetchImpl,
    })
    delivery = await deliverReport(
      paths,
      { kind: 'findings', findings: report.findings, coverage: report.coverage },
      undefined,
      () => api.ingestFindings(report.findings, report.coverage),
    )
  }

  const lines = [
    `Host check (${report.platform}, ${report.deep ? 'deep' : 'fast'})`,
    `Score: ${report.score}/100 | Findings: ${filtered.length}`,
  ]
  if (report.skippedChecks.length > 0) {
    lines.push('', 'Skipped checks:')
    for (const s of report.skippedChecks)
      lines.push(`  - ${s.check}: ${s.reason}`)
  }
  if (filtered.length > 0) {
    lines.push('', 'Findings:')
    for (const f of filtered) {
      lines.push(`  [${f.severity.toUpperCase()}] (${f.category}) ${f.title}`)
      if (f.remediation)
        lines.push(`    Remediation: ${f.remediation}`)
    }
  }

  const reportLine = deliveryLine(delivery)
  if (reportLine)
    lines.push('', reportLine)

  // A report that was asked for and not delivered is an error, whatever the checks found.
  const hostExit = delivery?.status === 'failed' ? 4 : exitCodeForSeverity(maxSeverity(filtered.map(f => f.severity)))
  if (options.format === 'sarif') {
    if (delivery?.status === 'failed')
      ctx.stderr?.(`Error: the findings report was not delivered: ${delivery.error}`)
    const sarif = findingsToSarif(filtered)
    return {
      exitCode: hostExit,
      data: sarif,
      humanText: JSON.stringify(sarif, null, 2),
    }
  }

  return {
    exitCode: hostExit,
    data: { ...report, findings: filtered, ...(delivery ? { reported: deliveryData(delivery) } : {}) },
    humanText: lines.join('\n'),
  }
}

export interface AuditCommandOptions {
  json?: boolean
  format?: 'text' | 'json' | 'cyclonedx'
  minSeverity?: string
  report?: boolean
  cveIndex?: string
  cveKey?: string
}

export async function runAuditCommand(
  options: AuditCommandOptions = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const minSev = parseMinSeverity(options.minSeverity)
  if (minSev === null)
    return minSeverityError(options.minSeverity)
  const enrolment = loadEnrolmentConfig(paths.enrolmentFile)
  const enrolled = options.report ? enrolment : null
  if (options.report && !enrolled)
    return commandError(NOT_ENROLLED_FOR_REPORT)
  const engine = new EngineClient(ctx.engineOptions)
  // The CVE index Guardian installed, verified against the key pinned at enrolment, unless
  // another index or key is given.
  const installedIndex = feedInstallPath(paths.feedsDir, 'cve')
  const cveIndexPath = options.cveIndex ?? (fs.existsSync(installedIndex) ? installedIndex : undefined)
  const cveKeyHex = options.cveKey
    ?? (cveIndexPath === installedIndex ? enrolment?.feedKey?.publicKey : undefined)
  let report: CveAuditReport
  try {
    report = await engine.runCveAudit({ cveIndexPath, cveKeyHex })
  }
  catch (err) {
    if (err instanceof ZavToolError)
      return { exitCode: 4, data: { error: err.message, failure: err.failure }, humanText: `Error: ${err.message}` }
    throw err
  }
  const filtered = report.exposures
    .filter(e => severityRank(e.severity) >= severityRank(minSev))
    .sort((a, b) => Number(b.kev) - Number(a.kev) || (b.cvss ?? 0) - (a.cvss ?? 0))

  let delivery: ReportDelivery<unknown> | undefined
  if (enrolled) {
    const api = new GuardianApiClient({
      baseUrl: enrolled.serverUrl,
      credential: enrolled.credential,
      fetchImpl: ctx.fetchImpl,
    })
    delivery = await deliverReport(
      paths,
      { kind: 'cve', inventoryRun: report.inventoryRun, exposures: report.exposures },
      report.inventoryRun,
      () => api.ingestCve(report.inventoryRun, report.exposures),
    )
  }

  const kevCount = filtered.filter(e => e.kev).length
  const lines = [
    `CVE audit (run ${report.inventoryRun})`,
    `Exposures: ${filtered.length} (${kevCount} KEV)`,
  ]
  for (const e of filtered) {
    const kevTag = e.kev ? ' [KEV]' : ''
    const fix = e.fixedVersion ? ` -> fix: ${e.fixedVersion}` : ''
    lines.push(`  [${e.severity.toUpperCase()}]${kevTag} ${e.cveId} ${e.package}@${e.installedVersion} (${e.ecosystem})${fix}`)
  }

  const severities: Severity[] = filtered.map(e => (e.kev ? 'critical' : e.severity))
  const reportLine = deliveryLine(delivery)
  if (reportLine)
    lines.push('', reportLine)
  // A report that was asked for and not delivered is an error, whatever the audit found.
  const auditExit = delivery?.status === 'failed' ? 4 : exitCodeForSeverity(maxSeverity(severities))
  if (options.format === 'cyclonedx') {
    if (delivery?.status === 'failed')
      ctx.stderr?.(`Error: the CVE report was not delivered: ${delivery.error}`)
    const vex = cveExposuresToCycloneDxVex(filtered)
    return {
      exitCode: auditExit,
      data: vex,
      humanText: JSON.stringify(vex, null, 2),
    }
  }

  return {
    exitCode: auditExit,
    data: { ...report, exposures: filtered, ...(delivery ? { reported: deliveryData(delivery) } : {}) },
    humanText: lines.join('\n'),
  }
}

export async function runUpdateCommand(
  options: { json?: boolean, kind?: 'rules' | 'cve' | 'all' } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const enrolled = loadEnrolmentConfig(paths.enrolmentFile)
  if (!enrolled) {
    return {
      exitCode: 4,
      data: { error: 'Not enrolled' },
      humanText: 'Error: host is not enrolled. Run `guardian enrol <server> <token>` to pull signed feeds.',
    }
  }

  const kinds: Array<'rules' | 'cve'> = options.kind && options.kind !== 'all' ? [options.kind] : ['rules', 'cve']
  const results = await updateHostFeeds({ enrolled, feedsDir: paths.feedsDir, kinds, fetchImpl: ctx.fetchImpl })
  const failed = results.filter(r => r.status === 'failed')

  const describe = (r: HostFeedResult): string => {
    if (r.status === 'failed')
      return `Feed ${r.kind}: refused, ${r.error}`
    if (r.status === 'unpublished')
      return `Feed ${r.kind}: nothing published on the server yet`
    return `Feed ${r.kind}: ${r.status === 'updated' ? 'updated' : 'up to date'} (v${r.version})`
  }

  return {
    exitCode: failed.length > 0 ? 4 : 0,
    data: { results },
    humanText: results.map(describe).join('\n'),
  }
}

export async function runQuarantineCommand(
  action: 'ls' | 'restore' | 'rm' | 'prune',
  id?: string,
  options: { json?: boolean, override?: boolean, reason?: string, yes?: boolean, days?: number, includeHeld?: boolean, includeOrphans?: boolean } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const store = new QuarantineStore(paths.quarantineDir)

  if (action === 'ls') {
    const records = store.list()
    const lines = records.length === 0
      ? ['Quarantine is empty.']
      : records.map(r => `${r.id}  [${r.state}]  ${r.signature}  ${r.originalPath}  (${formatBytes(r.size)})`)
    return { exitCode: 0, data: { records }, humanText: lines.join('\n') }
  }

  if (action === 'prune') {
    if ((options.includeHeld || options.includeOrphans) && !options.yes) {
      return {
        exitCode: 4,
        data: { error: 'Confirmation required' },
        humanText: `Refusing to delete ${options.includeHeld ? 'held quarantine blobs' : 'orphan quarantine blobs'} without --yes.`,
      }
    }
    const result = store.prune({
      olderThanDays: options.days ?? 30,
      includeHeld: Boolean(options.includeHeld),
      includeOrphans: Boolean(options.includeOrphans),
    })
    const keptOrphans = result.orphanBlobs - result.prunedOrphanBlobs
    return {
      exitCode: 0,
      data: result,
      humanText: [
        `Pruned ${result.prunedRecords} quarantine record(s), ${result.prunedHeldBlobs} held blob(s), and ${result.prunedOrphanBlobs} orphan blob(s) (${result.remainingRecords} remaining).`,
        ...(keptOrphans > 0 ? [`Kept ${keptOrphans} blob(s) no record names; one may be the only copy of a file. Delete them with --include-orphans --yes.`] : []),
      ].join('\n'),
    }
  }

  if (!id)
    return { exitCode: 4, data: { error: 'Missing quarantine id' }, humanText: `Error: specify a quarantine record id for \`guardian quarantine ${action} <id>\`.` }

  if (!options.yes) {
    return {
      exitCode: 4,
      data: { error: 'Confirmation required' },
      humanText: action === 'rm'
        ? `Refusing permanent delete of ${id} without --yes.`
        : `Refusing restore of ${id} without --yes.`,
    }
  }

  if (action === 'restore') {
    const engine = new EngineClient({ ...ctx.engineOptions, policy: loadHostPolicy(paths.dir) })
    try {
      // An engine that cannot open leaves the baseline, whose clean verdict restoreVerdict refuses.
      try {
        await engine.open()
      }
      catch (err) {
        if (!(err instanceof EngineUnavailableError))
          throw err
      }
      const record = await store.restore(id, {
        overrideSignature: Boolean(options.override),
        reason: options.reason,
        rescan: bytes => engine.restoreVerdict(bytes),
      })
      return {
        exitCode: 0,
        data: { record },
        humanText: `Restored ${record.originalPath} (id ${record.id}${record.restoreOverride ? ', signature override recorded' : ''}).`,
      }
    }
    catch (err) {
      return {
        exitCode: 4,
        data: { error: err instanceof Error ? err.message : String(err) },
        humanText: `Error: ${err instanceof Error ? err.message : String(err)}`,
      }
    }
    finally {
      await engine.close()
    }
  }

  try {
    const record = store.remove(id, { reason: options.reason })
    return {
      exitCode: 0,
      data: { record },
      humanText: `Permanently deleted quarantine item ${record.id} (${record.originalPath}).`,
    }
  }
  catch (err) {
    return {
      exitCode: 4,
      data: { error: err instanceof Error ? err.message : String(err) },
      humanText: `Error: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}

export async function runDaemonCommand(
  action: 'start' | 'stop' | 'status' | 'install' | 'uninstall',
  options: {
    json?: boolean
    serviceDir?: string
    platform?: 'darwin' | 'linux'
    once?: boolean
    foreground?: boolean
    intervalMs?: number
    signal?: AbortSignal
  } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  fs.mkdirSync(paths.dir, { recursive: true, mode: 0o700 })

  if (action === 'install') {
    let res: ReturnType<typeof installDaemonService>
    try {
      res = installDaemonService({ platform: options.platform, serviceDir: options.serviceDir, dataDir: paths.dir })
    }
    catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EACCES')
        throw err
      return { exitCode: 4, data: { error: (err as Error).message }, humanText: `Error: not permitted to write the service file (${(err as Error).message}); install it as root, or with --service-dir.` }
    }
    const written = res.changed ? `Installed daemon service at ${res.servicePath}` : `Daemon service already up to date at ${res.servicePath}`
    // A service in a directory of the operator's choosing is not one the service manager loads.
    if (options.serviceDir)
      return { exitCode: 0, data: { ...res, started: false }, humanText: `${written}; not started, since --service-dir was given.` }
    const activation = activateDaemonService(res, { run: ctx.runServiceCommand })
    if (!activation.ok) {
      return {
        exitCode: 4,
        data: { ...res, started: false, activation },
        humanText: `${written}, but it could not be started: ${activation.error}`,
      }
    }
    return {
      exitCode: 0,
      data: { ...res, started: true, activation },
      humanText: activation.commands.length > 0 ? `${written} and started it.` : `${written}; it is already running.`,
    }
  }

  if (action === 'uninstall') {
    // Stop and unload it first: a service whose file is gone keeps running until the next boot.
    if (!options.serviceDir) {
      const deactivation = deactivateDaemonService({ platform: options.platform, run: ctx.runServiceCommand })
      if (!deactivation.ok)
        return { exitCode: 4, data: { removed: false, deactivation }, humanText: `Error: the daemon service could not be stopped: ${deactivation.error}` }
    }
    const res = uninstallDaemonService({
      platform: options.platform,
      serviceDir: options.serviceDir,
    })
    if (res.removed && !options.serviceDir && (options.platform ?? process.platform) !== 'darwin')
      (ctx.runServiceCommand ?? runServiceCommandDefault)(['systemctl', 'daemon-reload'])
    return {
      exitCode: 0,
      data: res,
      humanText: res.removed
        ? `Stopped and removed daemon service at ${res.servicePath}`
        : `No daemon service installed at ${res.servicePath}`,
    }
  }

  if (action === 'status') {
    const daemon = runningDaemon(paths.pidFile, ctx.processStartedAt)
    const engine = new EngineClient(ctx.engineOptions)
    const healthy = await engine.ping()
    return {
      exitCode: 0,
      data: { running: daemon !== null, pid: daemon?.pid ?? null, engineHealthy: healthy },
      humanText: daemon
        ? `Guardian daemon running (pid ${daemon.pid}), engine ${healthy ? 'healthy' : 'unreachable'}.`
        : `Guardian daemon is stopped. Engine ${healthy ? 'available' : 'unreachable'}.`,
    }
  }

  if (action === 'stop') {
    const outcome = await stopDaemonInstance(paths.pidFile, { startedAt: ctx.processStartedAt, signal: ctx.signalDaemon })
    switch (outcome.state) {
      case 'not-running':
        return {
          exitCode: 0,
          data: { stopped: false, reason: 'not running', removedStalePidFile: outcome.removedStale },
          humanText: outcome.removedStale
            ? 'Guardian daemon is not running; removed a pid file that named no running daemon, and signalled nothing.'
            : 'Guardian daemon is not running.',
        }
      case 'stopped':
        return { exitCode: 0, data: { stopped: true, pid: outcome.pid }, humanText: `Stopped Guardian daemon (pid ${outcome.pid}).` }
      case 'not-permitted':
        return {
          exitCode: 4,
          data: { stopped: false, pid: outcome.pid, error: 'not permitted to signal the daemon' },
          humanText: `Error: the daemon (pid ${outcome.pid}) belongs to another user; stop it as that user, or through its service manager.`,
        }
      case 'still-running':
        return {
          exitCode: 4,
          data: { stopped: false, pid: outcome.pid, error: 'the daemon did not stop' },
          humanText: `Error: the daemon (pid ${outcome.pid}) was asked to stop but is still running.`,
        }
    }
  }

  // action === 'start': run autonomous daemon loop (`--foreground`), single tick (`--once`),
  // or quick startup/PID registration for non-blocking CLI invocation.
  if (options.once) {
    // One tick at a time per data directory: a tick beside the running daemon's would poll the
    // same commands and flush the same spool.
    let release: () => void
    try {
      release = claimDaemonInstance(paths.pidFile, ctx.processStartedAt)
    }
    catch (error) {
      if (!(error instanceof DaemonRunningError))
        throw error
      return {
        exitCode: 4,
        data: { started: false, error: error.message, pid: error.pid },
        humanText: `Error: ${error.message}; its next tick does the same work.`,
      }
    }
    const agent = new GuardianDaemonAgent({
      dataDir: paths.dir,
      engineOptions: ctx.engineOptions,
      fetchImpl: ctx.fetchImpl,
    })
    let summary: Awaited<ReturnType<GuardianDaemonAgent['runTick']>>
    try {
      summary = await agent.runTick()
      await agent.stop()
    }
    finally {
      release()
    }
    return {
      exitCode: 0,
      data: { started: true, mode: 'once', tick: summary },
      humanText: `Guardian daemon tick completed (heartbeat: ${summary.heartbeatOk ? 'ok' : 'offline'}, spooled flushed: ${summary.spool.flushed}, refused: ${summary.spool.rejected}, commands: ${summary.commandsExecuted.length}).`,
    }
  }

  if (options.foreground) {
    const agent = new GuardianDaemonAgent({
      dataDir: paths.dir,
      intervalMs: options.intervalMs,
      engineOptions: ctx.engineOptions,
      fetchImpl: ctx.fetchImpl,
      processStartedAt: ctx.processStartedAt,
    })
    try {
      await agent.start()
    }
    catch (error) {
      if (!(error instanceof DaemonRunningError))
        throw error
      await agent.stop()
      return { exitCode: 4, data: { started: false, error: error.message, pid: error.pid }, humanText: `Error: ${error.message}.` }
    }
    await new Promise<void>((resolve) => {
      const shutdown = () => {
        process.off('SIGTERM', shutdown)
        process.off('SIGINT', shutdown)
        void agent.stop().then(resolve)
      }
      process.on('SIGTERM', shutdown)
      process.on('SIGINT', shutdown)
      // A signal that fired during the first tick would never call a listener added now.
      if (options.signal?.aborted)
        shutdown()
      else
        options.signal?.addEventListener('abort', shutdown, { once: true })
    })
    return {
      exitCode: 0,
      data: { started: true, mode: 'foreground', stoppedGracefully: true },
      humanText: 'Guardian daemon shut down gracefully.',
    }
  }

  // Plain `start` used to write a pid file and exit, which looked like a running daemon to
  // `status` and made launchd restart it every ten seconds without a single tick running.
  return {
    exitCode: 4,
    data: { error: 'Choose how to run the daemon' },
    humanText: [
      'The daemon runs under a service manager or in this terminal:',
      '  guardian daemon install          install it as a launchd or systemd service',
      '  guardian daemon start --foreground   run the loop here until Ctrl-C',
      '  guardian daemon start --once         run a single tick and exit',
    ].join('\n'),
  }
}

/**
 * The engine's version, or null when it cannot say: a socket engine that is down answers no
 * VERSION, and `status` and `doctor` exist to describe exactly that state.
 */
async function engineVersionIfReachable(engine: EngineClient, healthy: boolean): Promise<string | null> {
  if (!healthy)
    return null
  try {
    return await engine.version()
  }
  catch {
    // It answered PING and then stopped answering: as unknown as if it had never answered.
    return null
  }
}

export async function runStatusCommand(
  _options: { json?: boolean } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const enrolled = loadEnrolmentConfig(paths.enrolmentFile)
  const { policy, source: policySource, problem: policyProblem } = resolveHostPolicy(paths.dir)
  const store = new QuarantineStore(paths.quarantineDir)
  const heldCount = store.list('held').length
  const engine = new EngineClient({ ...ctx.engineOptions, policy })
  let unavailable: string | null = null
  try {
    await engine.open()
  }
  catch (err) {
    if (!(err instanceof EngineUnavailableError))
      throw err
    unavailable = err.message
  }
  const healthy = unavailable === null && await engine.ping()
  const version = await engineVersionIfReachable(engine, healthy)
  const coverage = engine.coverage()
  await engine.close()

  const data = {
    platform: currentPlatform(),
    engine: {
      transport: engine.transport,
      version,
      healthy,
      coverage: coverage.mode,
      degradedReason: coverage.degradedReason,
    },
    enrolled: enrolled
      ? { serverUrl: enrolled.serverUrl, hostId: enrolled.hostId, hostName: enrolled.hostName, nodeId: enrolled.nodeId }
      : null,
    policy: {
      name: policy.name,
      source: policySource,
      problem: policyProblem,
      failClosed: policy.failClosed,
      surfaces: policy.surfaces,
    },
    quarantine: {
      held: heldCount,
    },
  }

  const lines = [
    `Guardian status (${data.platform})`,
    `Engine:     ${version ?? 'version unknown'} (${engine.transport}, ${healthy ? 'healthy' : 'offline'})`,
    ...(coverage.mode === 'baseline' ? [`Coverage:   EICAR test signature only, no real malware detection (${coverage.degradedReason})`] : []),
    `Enrolment:  ${enrolled ? `${enrolled.hostName} on ${enrolled.serverUrl} (host #${enrolled.hostId})` : 'Not enrolled'}`,
    `Policy:     ${policy.name} (fail-closed: ${policy.failClosed ? 'on' : 'off'})`,
    ...(policyProblem ? [`            ${policyProblem}`] : []),
    `Quarantine: ${heldCount} file(s) held`,
  ]
  // A host scanning with the defaults because its own policy will not load is not healthy either.
  return { exitCode: healthy && !policyProblem ? 0 : 4, data, humanText: lines.join('\n') }
}

export interface DoctorCheckItem {
  name: string
  status: 'pass' | 'warn' | 'fail'
  detail: string
}

export interface DoctorReport {
  overall: 'ok' | 'warn' | 'fail'
  platform: HostPlatform
  dataDir: string
  checks: DoctorCheckItem[]
}

/**
 * Run host operational diagnostics (#61): engine health, enrolment & server reachability,
 * local policy validity, quarantine blob integrity, offline spool backlog, and daemon state.
 */
export async function runDoctorCommand(
  _options: { json?: boolean } = {},
  ctx: CliContext = {},
): Promise<CommandResult<DoctorReport>> {
  const paths = resolvePaths(ctx)
  const checks: DoctorCheckItem[] = []

  // 1. Engine check: a configured engine that cannot open fails; the EICAR-only baseline warns.
  const engine = new EngineClient({ ...ctx.engineOptions, policy: loadHostPolicy(paths.dir) })
  let engineUnavailable: string | null = null
  try {
    await engine.open()
  }
  catch (err) {
    if (!(err instanceof EngineUnavailableError))
      throw err
    engineUnavailable = err.message
  }
  const engineHealthy = engineUnavailable === null && await engine.ping()
  const engineVersion = await engineVersionIfReachable(engine, engineHealthy)
  const engineCoverage = engine.coverage()
  await engine.close()
  checks.push({
    name: 'engine',
    status: !engineHealthy ? 'fail' : engineCoverage.mode === 'baseline' ? 'warn' : 'pass',
    detail: engineUnavailable
      ?? (!engineHealthy
        ? `Engine unreachable via ${engine.transport}`
        : engineCoverage.mode === 'baseline'
          ? `${engineVersion} scans with the EICAR test signature only, which detects no real malware: ${engineCoverage.degradedReason}`
          : `${engineVersion} reachable via ${engine.transport}`),
  })

  // 2. Policy validity: both the synced policy and the host's own one must parse.
  const policyFiles = hostPolicyFiles(paths.dir)
  const invalidPolicies: string[] = []
  for (const file of [policyFiles.synced, policyFiles.local]) {
    if (!fs.existsSync(file))
      continue
    try {
      loadPolicyFromFile(file)
    }
    catch (err) {
      invalidPolicies.push(`${path.basename(file)}: ${err instanceof Error ? err.message : String(err)}`)
    }
  }
  if (invalidPolicies.length > 0) {
    checks.push({ name: 'policy', status: 'fail', detail: `Invalid policy, so the defaults apply (${invalidPolicies.join('; ')})` })
  }
  else {
    const active = loadHostPolicy(paths.dir)
    const source = fs.existsSync(policyFiles.synced)
      ? 'synced from the server'
      : fs.existsSync(policyFiles.local) ? 'from policy.local.json' : 'built-in default'
    checks.push({ name: 'policy', status: 'pass', detail: `Loaded "${active.name}", ${source} (fail-closed: ${active.failClosed ? 'on' : 'off'})` })
  }

  // 3. Quarantine integrity check across all held blobs
  const store = new QuarantineStore(paths.quarantineDir)
  const held = store.list('held')
  const corrupt: string[] = []
  for (const item of held) {
    const v = store.verify(item.id)
    if (!v.ok)
      corrupt.push(`${item.id}: ${v.reason ?? 'failed'}`)
  }
  checks.push({
    name: 'quarantine',
    status: corrupt.length > 0 ? 'fail' : 'pass',
    detail: corrupt.length > 0
      ? `${corrupt.length} of ${held.length} held quarantine blob(s) failed verification (${corrupt[0]})`
      : `${held.length} held quarantine item(s) verified intact`,
  })

  // 4. Offline report spool backlog check
  const spool = new ReportSpool(paths.spoolDir)
  const spoolStats = spool.stats()
  const spoolProblems: string[] = []
  if (spoolStats.pending > 0)
    spoolProblems.push(`${spoolStats.pending} report(s) queued offline (${formatBytes(spoolStats.bytes)}) awaiting server flush`)
  if (spoolStats.rejected > 0)
    spoolProblems.push(`${spoolStats.rejected} report(s) the server refused are kept in ${spool.rejectedDir}`)
  if (spoolStats.evicted > 0)
    spoolProblems.push(`${spoolStats.evicted} report(s) were dropped to keep the spool within its limits, the last at ${spoolStats.lastEvictedAt ?? 'an unknown time'}`)
  checks.push({
    name: 'spool',
    status: spoolProblems.length > 0 ? 'warn' : 'pass',
    detail: spoolProblems.length > 0 ? spoolProblems.join('; ') : 'Offline report spool is empty',
  })

  // 5. Enrolment, permissions, and server health probe
  const enrolled = loadEnrolmentConfig(paths.enrolmentFile)
  if (!enrolled) {
    checks.push({
      name: 'enrolment',
      status: 'pass',
      detail: 'Standalone mode (host is not enrolled with a Guardian server)',
    })
  }
  else {
    let permWarn = ''
    if (process.platform !== 'win32') {
      const mode = fs.statSync(paths.enrolmentFile).mode & 0o077
      if (mode !== 0)
        permWarn = ` (permissions too open: ${(fs.statSync(paths.enrolmentFile).mode & 0o777).toString(8)}, expected 600)`
    }
    const fetchFn = ctx.fetchImpl ?? fetch
    try {
      const res = await fetchFn(`${enrolled.serverUrl.replace(/\/+$/, '')}/api/health`, { method: 'GET' })
      checks.push({
        name: 'enrolment',
        status: !res.ok || permWarn ? 'warn' : 'pass',
        detail: res.ok
          ? `Enrolled as ${enrolled.hostName} (#${enrolled.hostId}); server healthy${permWarn}`
          : `Enrolled as ${enrolled.hostName}; server /api/health returned HTTP ${res.status}${permWarn}`,
      })
    }
    catch (err) {
      checks.push({
        name: 'enrolment',
        status: 'warn',
        detail: `Enrolled as ${enrolled.hostName}, but server unreachable (${err instanceof Error ? err.message : 'network error'})${permWarn}`,
      })
    }
  }

  // 6. The data directory holds the host's credential, quarantined files and queued reports.
  if (process.platform !== 'win32' && fs.existsSync(paths.dir)) {
    const mode = fs.statSync(paths.dir).mode & 0o777
    checks.push(mode & 0o077
      ? { name: 'data directory', status: 'warn', detail: `${paths.dir} is open to other users (mode ${mode.toString(8)}); run: chmod 700 '${paths.dir}'` }
      : { name: 'data directory', status: 'pass', detail: `${paths.dir} is private to its owner` })
  }

  // 7. Daemon liveness: the recorded process, not merely some process with its pid.
  const daemon = runningDaemon(paths.pidFile, ctx.processStartedAt)
  checks.push({
    name: 'daemon',
    status: daemon ? 'pass' : 'warn',
    detail: daemon ? `Daemon active (pid ${daemon.pid})` : 'Daemon is not currently running',
  })

  const hasFail = checks.some(c => c.status === 'fail')
  const hasWarn = checks.some(c => c.status === 'warn')
  const overall: DoctorReport['overall'] = hasFail ? 'fail' : hasWarn ? 'warn' : 'ok'
  const exitCode: 0 | 1 | 4 = hasFail ? 4 : hasWarn ? 1 : 0

  const lines = [
    `Guardian doctor (${currentPlatform()}, overall: ${overall.toUpperCase()})`,
    ...checks.map(c => `  [${c.status.toUpperCase()}] ${c.name}: ${c.detail}`),
  ]

  return {
    exitCode,
    data: { overall, platform: currentPlatform(), dataDir: paths.dir, checks },
    humanText: lines.join('\n'),
  }
}

/**
 * Enrol this host. The token is best given on standard input (`tokenStdin`) or in
 * `GUARDIAN_ENROLMENT_TOKEN`: on the command line it shows in the process list and the shell's
 * history. The server must be https, or http to this machine, unless `allowInsecureHttp`.
 */
export async function runEnrolCommand(
  serverUrl: string,
  token: string | undefined,
  options: { json?: boolean, name?: string, role?: HostRole, tokenStdin?: boolean, allowInsecureHttp?: boolean } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const refuse = (error: string): CommandResult => ({ exitCode: 4, data: { error }, humanText: `Error: ${error}` })
  if (!serverUrl)
    return refuse('usage is `guardian enrol <server> --token-stdin`, with the token on standard input')
  if (token && options.tokenStdin)
    return refuse('give the token once: on standard input with --token-stdin, or as an argument, not both')

  let given = token?.trim()
  if (!given && options.tokenStdin)
    given = (await (ctx.readStdin ?? readProcessStdin)()).split(/\r?\n/, 1)[0]!.trim()
  if (!given && !options.tokenStdin)
    given = (ctx.env ?? process.env)[ENROLMENT_TOKEN_ENV]?.trim()
  if (!given)
    return refuse(options.tokenStdin ? 'no enrolment token on standard input' : `no enrolment token: pass --token-stdin and give it on standard input, or set ${ENROLMENT_TOKEN_ENV}`)

  let baseUrl: string
  try {
    baseUrl = enrolmentServerUrl(serverUrl, { allowInsecureHttp: options.allowInsecureHttp })
  }
  catch (err) {
    if (err instanceof EnrolmentUrlError && err.reason === 'plaintext')
      return refuse(`${err.message}, or pass --allow-insecure-http to send them in plaintext anyway`)
    return refuse(err instanceof Error ? err.message : String(err))
  }

  const paths = resolvePaths(ctx)
  const hostName = options.name ?? os.hostname()
  const role: HostRole = options.role ?? (process.platform === 'darwin' ? 'desktop' : 'server')
  const api = new GuardianApiClient({ baseUrl, fetchImpl: ctx.fetchImpl })

  try {
    const enrolled = await api.enrol({
      token: given,
      name: hostName,
      platform: currentPlatform(),
      role,
      agentVersion: GUARDIAN_VERSION,
    })

    saveEnrolmentConfig(paths.enrolmentFile, {
      serverUrl: api.baseUrl,
      hostId: enrolled.hostId,
      hostName,
      nodeId: enrolled.nodeId,
      credential: enrolled.credential,
      feedKey: enrolled.feedKey,
      enrolledAt: new Date().toISOString(),
    })

    return {
      exitCode: 0,
      data: {
        serverUrl: api.baseUrl,
        hostId: enrolled.hostId,
        hostName,
        nodeId: enrolled.nodeId,
        feedKeyPinned: Boolean(enrolled.feedKey),
      },
      humanText: `Enrolled host "${hostName}" (#${enrolled.hostId}, node ${enrolled.nodeId}) with ${api.baseUrl}.`,
    }
  }
  catch (err) {
    return {
      exitCode: 4,
      data: { error: err instanceof Error ? err.message : String(err) },
      humanText: `Enrolment failed: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}
