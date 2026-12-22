/** The `guardian status` and `guardian doctor` commands. */
import * as fs from 'node:fs'
import * as path from 'node:path'
import {
  currentPlatform,
  EngineClient,
  EngineUnavailableError,
  type HostPlatform,
  loadEnrolmentConfig,
  loadPolicyFromFile,
  QuarantineStore,
  ReportSpool,
} from '@guardian/core'
import { runningDaemon } from '../daemon-instance'
import { hostPolicyFiles, loadHostPolicy, resolveHostPolicy } from '../host-policy'
import { type CliContext, type CommandResult, resolvePaths } from './context'
import { formatBytes } from './format'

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
