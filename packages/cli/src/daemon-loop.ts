/**
 * Autonomous long-running Guardian host daemon loop (#56):
 * - Sends periodic heartbeats reporting engine version, database version, and protection status
 * - Flushes the local offline ReportSpool (`~/.guardian/spool/`) when connectivity is available
 * - Polls and executes queued operator HostCommands (`quarantine_restore`, `quarantine_delete`,
 *   `policy_sync`, `scan_now`, `feed_update`) and acknowledges completion/failure back to Guardian
 * - Handles graceful SIGTERM/SIGINT shutdown by awaiting in-flight ticks and acknowledgements
 *
 * A tick never throws: any failure is returned in its summary and the next tick runs on time.
 * A command's outcome is written to an ack journal before it is acknowledged, so an ack that fails
 * is retried on the next tick instead of the command being run, and failing, a second time.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import { claimDaemonInstance, type ProcessStartedAt } from './daemon-instance'
import {
  EngineClient,
  type EngineClientOptions,
  EngineUnavailableError,
  GuardianApiClient,
  GUARDIAN_VERSION,
  type HostCommand,
  QuarantineStore,
  ReportSpool,
  type SpoolFlushResult,
  type GuardianPolicy,
  installedFeedVersion,
  isReportRejected,
  loadEnrolmentConfig,
  mergePolicies,
  parsePolicy,
  savePolicyToFile,
  type StoredEnrolmentConfig,
} from '@guardian/core'
import { feedInstallPath, updateHostFeeds } from './feeds'
import { hostPolicyFiles, loadHostPolicy, loadLocalHostPolicy, resolveHostPolicy } from './host-policy'

export interface DaemonLoopOptions {
  dataDir: string
  agentVersion?: string
  /** Milliseconds between ticks (default 30 s, at least 50). Each wait varies by up to 10%. */
  intervalMs?: number
  engineOptions?: EngineClientOptions
  fetchImpl?: typeof fetch
  spoolBaseBackoffMs?: number
  onTick?: (summary: DaemonTickSummary) => void
  /** How to ask when a process started; tests replace it. */
  processStartedAt?: ProcessStartedAt
}

export interface DaemonCommandExecution {
  commandId: number
  kind: HostCommand['kind']
  status: 'completed' | 'failed'
  result: Record<string, unknown>
}

export interface DaemonTickSummary {
  timestamp: string
  enrolled: boolean
  heartbeatOk: boolean
  spool: SpoolFlushResult
  commandsExecuted: DaemonCommandExecution[]
  error?: string
}

function parseCommandPayload(raw: unknown): Record<string, unknown> {
  if (!raw)
    return {}
  if (typeof raw === 'object')
    return raw as Record<string, unknown>
  try {
    return JSON.parse(String(raw)) as Record<string, unknown>
  }
  catch {
    return {}
  }
}

function findQuarantineRecord(store: QuarantineStore, payload: Record<string, unknown>) {
  const items = store.list()
  const byId = payload.localId ?? payload.quarantineLocalId ?? payload.id
  if (typeof byId === 'string') {
    const match = items.find(i => i.id === byId)
    if (match)
      return match
  }
  if (typeof payload.storedAt === 'string') {
    const match = items.find(i => i.storedPath === payload.storedAt)
    if (match)
      return match
  }
  if (typeof payload.originalPath === 'string') {
    const match = items.find(i => i.originalPath === payload.originalPath && i.state === 'held')
      ?? items.find(i => i.originalPath === payload.originalPath)
    if (match)
      return match
  }
  if (typeof payload.sha256 === 'string') {
    const match = items.find(i => i.sha256 === payload.sha256 && i.state === 'held')
    if (match)
      return match
  }
  return null
}

interface CommandDeps {
  api: GuardianApiClient
  engine: EngineClient
  /** Why the configured engine could not open this tick, if it could not. */
  engineError: string | null
  store: QuarantineStore
  spool: ReportSpool
  /** Holds policy.json and policy.local.json (see host-policy.ts). */
  dataDir: string
  policyFile: string
  feedsDir: string
  enrolled: StoredEnrolmentConfig
  fetchImpl?: typeof fetch
}

type CommandOutcome = Pick<DaemonCommandExecution, 'status' | 'result'>

/** Carry out one command. Throws on failure; acknowledging is the caller's job. */
async function performHostCommand(cmd: HostCommand, deps: CommandDeps): Promise<CommandOutcome> {
  const payload = parseCommandPayload(cmd.payload)

  if (cmd.kind === 'quarantine_restore') {
    const target = findQuarantineRecord(deps.store, payload)
    if (!target)
      throw new Error(`No matching local quarantine item found for command #${cmd.id}`)

    const restored = await deps.store.restore(target.id, {
      overrideSignature: cmd.overrideSignature === true || payload.overrideSignature === true,
      reason: cmd.reason ?? (typeof payload.reason === 'string' ? payload.reason : undefined),
      restoredBy: cmd.issuedBy ?? 'guardian-server',
      rescan: bytes => deps.engine.restoreVerdict(bytes),
    })
    return {
      status: 'completed',
      result: {
        quarantineId: restored.id,
        originalPath: restored.originalPath,
        state: restored.state,
        restoreOverride: restored.restoreOverride ?? false,
      },
    }
  }

  if (cmd.kind === 'quarantine_delete') {
    const target = findQuarantineRecord(deps.store, payload)
    if (!target)
      throw new Error(`No matching local quarantine item found for command #${cmd.id}`)

    const deleted = deps.store.remove(target.id, {
      reason: cmd.reason ?? (typeof payload.reason === 'string' ? payload.reason : undefined),
    })
    return {
      status: 'completed',
      result: { quarantineId: deleted.id, originalPath: deleted.originalPath, state: deleted.state },
    }
  }

  if (cmd.kind === 'policy_sync') {
    const synced = await deps.api.getHostPolicy()
    // The server policy goes over the host's own policy.local.json: its exclusions and
    // suppressions add to the server's, and every other field follows the server. Merging over
    // the previous policy.json instead would keep exclusions the server has since dropped.
    const local = loadLocalHostPolicy(deps.dataDir)
    const merged = mergePolicies(local, {
      ...(synced.policy ? parsePolicy(synced.policy) : {}),
      suppressions: synced.suppressions.map(s => ({
        findingKey: s.findingKey,
        check: s.check,
        reason: s.reason ?? '',
        expiresAt: s.expiresAt,
      })),
    })
    savePolicyToFile(deps.policyFile, merged)
    return { status: 'completed', result: { policyName: merged.name, suppressions: synced.suppressions.length } }
  }

  if (cmd.kind === 'scan_now') {
    const targets = Array.isArray(payload.paths)
      ? payload.paths.map(String)
      : typeof payload.path === 'string'
        ? [payload.path]
        : []
    if (targets.length === 0)
      throw new Error('scan_now command requires payload.path or payload.paths')
    if (deps.engineError)
      throw new Error(deps.engineError)

    const report = await deps.engine.scanPaths(targets, { policy: loadHostPolicy(deps.dataDir), trigger: 'manual' })
    try {
      await deps.api.ingestScans([report])
    }
    catch (err) {
      // Queue the report to send later, unless the server refused it: then sending it again
      // cannot succeed, and the command fails with the server's reason. A report the spool
      // cannot take fails the command the same way.
      if (isReportRejected(err))
        throw new Error(`The server refused the scan report: ${err.message}`)
      deps.spool.enqueue({ kind: 'scans', scans: [report] }, report.scanKey)
    }
    return { status: 'completed', result: { scanKey: report.scanKey, files: report.files, infected: report.infected } }
  }

  if (cmd.kind === 'feed_update') {
    const kinds: Array<'rules' | 'cve'> = payload.kind === 'rules' || payload.kind === 'cve'
      ? [payload.kind]
      : ['rules', 'cve']
    const results = await updateHostFeeds({ enrolled: deps.enrolled, feedsDir: deps.feedsDir, kinds, fetchImpl: deps.fetchImpl })
    const failed = results.filter(r => r.status === 'failed')
    // A feed that failed verification is a failed command, so the operator sees it.
    return failed.length > 0
      ? { status: 'failed', result: { results, error: failed.map(r => `${r.kind}: ${r.error}`).join('; ') } }
      : { status: 'completed', result: { results } }
  }

  throw new Error(`Unsupported command kind "${String((cmd as { kind?: unknown }).kind)}"`)
}

async function runHostCommand(cmd: HostCommand, deps: CommandDeps): Promise<CommandOutcome> {
  try {
    return await performHostCommand(cmd, deps)
  }
  catch (err) {
    return { status: 'failed', result: { error: err instanceof Error ? err.message : String(err) } }
  }
}

/**
 * Outcomes of commands carried out but not yet acknowledged. An outcome is recorded before its
 * ack is sent and dropped once the server has it, so a restore whose ack was lost is acknowledged
 * again rather than run again.
 */
export class AckJournal {
  constructor(private readonly file: string) {}

  private read(): Record<string, { kind: HostCommand['kind'] } & CommandOutcome> {
    try {
      return JSON.parse(fs.readFileSync(this.file, 'utf8')) as Record<string, { kind: HostCommand['kind'] } & CommandOutcome>
    }
    catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT')
        return {}
      throw err
    }
  }

  private write(entries: Record<string, unknown>): void {
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 })
    const tmp = `${this.file}.${process.pid}.tmp`
    fs.writeFileSync(tmp, `${JSON.stringify(entries)}\n`, { mode: 0o600 })
    fs.renameSync(tmp, this.file)
  }

  get(id: number): ({ kind: HostCommand['kind'] } & CommandOutcome) | null {
    return this.read()[String(id)] ?? null
  }

  pending(): Array<{ id: number, kind: HostCommand['kind'] } & CommandOutcome> {
    return Object.entries(this.read()).map(([id, entry]) => ({ id: Number(id), ...entry }))
  }

  record(id: number, entry: { kind: HostCommand['kind'] } & CommandOutcome): void {
    this.write({ ...this.read(), [String(id)]: entry })
  }

  clear(id: number): void {
    const entries = this.read()
    delete entries[String(id)]
    this.write(entries)
  }
}

export const DEFAULT_DAEMON_INTERVAL_MS = 30_000
const MIN_DAEMON_INTERVAL_MS = 50

/** A usable tick interval: the default for a missing or non-finite value, never under 50 ms. */
export function normalizeIntervalMs(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value))
    return DEFAULT_DAEMON_INTERVAL_MS
  return Math.max(MIN_DAEMON_INTERVAL_MS, value)
}

function enginePolicyKey(policy: GuardianPolicy): string {
  return JSON.stringify([policy.failClosed, policy.limits.maxFileSize])
}

/**
 * Long-running autonomous host daemon agent loop with graceful shutdown.
 */
export class GuardianDaemonAgent {
  private readonly options: DaemonLoopOptions
  private readonly spool: ReportSpool
  private readonly store: QuarantineStore
  private readonly acks: AckJournal
  private engine: EngineClient
  /** The policy fields the engine was built with; a policy_sync that changes them rebuilds it. */
  private enginePolicyKey: string
  private readonly enrolmentFile: string
  private readonly policyFile: string
  private readonly dataDir: string
  private readonly feedsDir: string
  private readonly pidFile: string
  private timer: ReturnType<typeof setTimeout> | null = null
  private inFlight: Promise<DaemonTickSummary> | null = null
  private stopped = false
  private releaseInstance: (() => void) | null = null

  constructor(options: DaemonLoopOptions) {
    this.options = options
    const dir = path.resolve(options.dataDir)
    this.enrolmentFile = path.join(dir, 'enrolment.json')
    this.policyFile = hostPolicyFiles(dir).synced
    this.dataDir = dir
    this.feedsDir = path.join(dir, 'feeds')
    this.pidFile = path.join(dir, 'daemon.pid')
    this.spool = new ReportSpool(path.join(dir, 'spool'), {
      baseBackoffMs: options.spoolBaseBackoffMs ?? 5_000,
    })
    this.store = new QuarantineStore(path.join(dir, 'quarantine'))
    this.acks = new AckJournal(path.join(dir, 'pending-acks.json'))
    const policy = this.loadPolicy()
    this.engine = new EngineClient({ ...options.engineOptions, policy })
    this.enginePolicyKey = enginePolicyKey(policy)
  }

  private loadPolicy(): GuardianPolicy {
    return loadHostPolicy(this.dataDir)
  }

  /** Rebuild the engine when the policy it depends on (fail-closed, size limit) has changed. */
  private async refreshEngine(): Promise<void> {
    const policy = this.loadPolicy()
    const key = enginePolicyKey(policy)
    if (key === this.enginePolicyKey)
      return
    await this.engine.close()
    this.engine = new EngineClient({ ...this.options.engineOptions, policy })
    this.enginePolicyKey = key
  }

  getSpool(): ReportSpool {
    return this.spool
  }

  /** Run one tick. Never rejects: a failure is reported in the summary's `error`. */
  async runTick(nowMs = Date.now()): Promise<DaemonTickSummary> {
    if (this.inFlight)
      return this.inFlight

    const task = this.executeTick(nowMs).catch((err): DaemonTickSummary => ({
      timestamp: new Date(nowMs).toISOString(),
      enrolled: false,
      heartbeatOk: false,
      spool: { flushed: 0, failed: 0, deferred: 0, rejected: 0, remaining: 0 },
      commandsExecuted: [],
      error: err instanceof Error ? err.message : String(err),
    }))
    this.inFlight = task
    try {
      const summary = await task
      try {
        this.options.onTick?.(summary)
      }
      catch {
        // A faulty observer must not stop the loop.
      }
      return summary
    }
    finally {
      this.inFlight = null
    }
  }

  private async executeTick(nowMs: number): Promise<DaemonTickSummary> {
    const timestamp = new Date(nowMs).toISOString()
    const enrolled = loadEnrolmentConfig(this.enrolmentFile)
    if (!enrolled) {
      return {
        timestamp,
        enrolled: false,
        heartbeatOk: false,
        spool: { flushed: 0, failed: 0, deferred: 0, rejected: 0, remaining: this.spool.stats().pending },
        commandsExecuted: [],
      }
    }

    const api = new GuardianApiClient({
      baseUrl: enrolled.serverUrl,
      credential: enrolled.credential,
      fetchImpl: this.options.fetchImpl,
    })

    // A fail-closed engine that cannot open is reported, not thrown: the host stays reachable
    // and the server sees why it is not protected. open() is a no-op once the engine is open.
    await this.refreshEngine()
    let engineError: string | null = null
    try {
      await this.engine.open()
    }
    catch (err) {
      if (!(err instanceof EngineUnavailableError))
        throw err
      engineError = err.message
    }
    const coverage = this.engine.coverage()

    let heartbeatOk = false
    let tickError: string | undefined
    const commandsExecuted: DaemonCommandExecution[] = []

    try {
      const rulesVersion = installedFeedVersion('rules', feedInstallPath(this.feedsDir, 'rules'))
      await api.heartbeat({
        agentVersion: this.options.agentVersion ?? GUARDIAN_VERSION,
        // The signature data in use: the installed rules feed, else the engine's database file.
        databaseVersion: rulesVersion > 0 ? `rules-${rulesVersion}` : (this.engine.databaseLabel() ?? undefined),
        protection: {
          // This daemon scans on command and on schedule; it does not watch files as they change.
          realtime: false,
          daemonHealthy: engineError === null,
          engine: this.engine.transport,
          coverage: coverage.mode,
          // A policy file that will not load means the defaults are in force: the server shows why.
          degradedReason: engineError ?? resolveHostPolicy(this.dataDir).problem ?? coverage.degradedReason,
        },
      })
      heartbeatOk = true
    }
    catch (err) {
      tickError = err instanceof Error ? err.message : String(err)
    }

    // Attempt spool replay even if heartbeat failed transiently; ReportSpool backs off automatically.
    const spoolResult = await this.spool.flush(api, { nowMs })

    if (heartbeatOk) {
      try {
        // Outcomes whose ack was lost last time go first.
        for (const pending of this.acks.pending()) {
          await api.ackCommand(pending.id, pending.status, pending.result)
          this.acks.clear(pending.id)
        }

        const { commands } = await api.pollCommands()
        const deps: CommandDeps = {
          api,
          engine: this.engine,
          engineError,
          store: this.store,
          spool: this.spool,
          dataDir: this.dataDir,
          policyFile: this.policyFile,
          feedsDir: this.feedsDir,
          enrolled,
          fetchImpl: this.options.fetchImpl,
        }
        for (const cmd of commands) {
          const outcome = this.acks.get(cmd.id) ?? await runHostCommand(cmd, deps)
          this.acks.record(cmd.id, { kind: cmd.kind, ...outcome })
          commandsExecuted.push({ commandId: cmd.id, kind: cmd.kind, ...outcome })
          await api.ackCommand(cmd.id, outcome.status, outcome.result)
          this.acks.clear(cmd.id)
        }
      }
      catch (err) {
        tickError = tickError ?? (err instanceof Error ? err.message : String(err))
      }
    }

    return {
      timestamp,
      enrolled: true,
      heartbeatOk,
      spool: spoolResult,
      commandsExecuted,
      ...(tickError ? { error: tickError } : {}),
    }
  }

  /**
   * Run the loop until `stop`. Throws `DaemonRunningError` when another daemon is already running
   * for this data directory: two would poll the same commands and flush the same spool.
   */
  async start(): Promise<void> {
    this.releaseInstance ??= claimDaemonInstance(this.pidFile, this.options.processStartedAt)
    this.stopped = false
    const intervalMs = normalizeIntervalMs(this.options.intervalMs)
    // Each wait is the interval give or take 10%, so a fleet restarted together spreads out
    // instead of polling the server in lockstep. The next tick is scheduled only after this one
    // has finished, so ticks never overlap.
    const loop = async (): Promise<void> => {
      await this.runTick()
      if (this.stopped)
        return
      this.timer = setTimeout(() => void loop(), intervalMs * (0.9 + Math.random() * 0.2))
    }
    await loop()
  }

  /** Gracefully stop the loop, waiting for any in-flight command acks or spool flushes to settle. */
  async stop(): Promise<void> {
    this.stopped = true
    if (this.timer) {
      clearTimeout(this.timer)
      this.timer = null
    }
    if (this.inFlight) {
      try {
        await this.inFlight
      }
      catch {
        // Ignore in-flight error on shutdown
      }
    }
    await this.engine.close()
    this.releaseInstance?.()
    this.releaseInstance = null
  }
}
