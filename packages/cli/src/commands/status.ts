/** The `guardian status` and `guardian doctor` commands. */
import * as fs from 'node:fs'
import {
  currentPlatform,
  type HostPlatform,
  loadEnrolmentConfig,
  QuarantineStore,
  ReportSpool,
} from '@guardian/core'
import { runningDaemon } from '../daemon-instance'
import { loadHostPolicy, resolveHostPolicy } from '../host-policy'
import { type CliContext, type CommandResult, resolvePaths } from './context'
import { probeEngine } from './engine-probe'
import { formatBytes } from './format'

/** How long `doctor` waits for the server to answer before it calls it unreachable. */
const HEALTH_PROBE_TIMEOUT_MS = 10_000

export async function runStatusCommand(
  _options: { json?: boolean } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const enrolled = loadEnrolmentConfig(paths.enrolmentFile)
  const { policy, source: policySource, problem: policyProblem } = resolveHostPolicy(paths.dir)
  const store = new QuarantineStore(paths.quarantineDir)
  const heldCount = store.list('held').length
  const engine = await probeEngine({ ...ctx.engineOptions, policy })

  const data = {
    platform: currentPlatform(),
    engine: {
      transport: engine.transport,
      version: engine.version,
      healthy: engine.healthy,
      coverage: engine.coverage,
      degradedReason: engine.degradedReason,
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
    `Engine:     ${engine.version ?? 'version unknown'} (${engine.transport}, ${engine.summary})`,
    ...(engine.coverage === 'baseline'
      ? [`Coverage:   no real malware detection: ${engine.degradedReason}`]
      : engine.degradedReason ? [`Coverage:   ${engine.degradedReason}`] : []),
    `Enrolment:  ${enrolled ? `${enrolled.hostName} on ${enrolled.serverUrl} (host #${enrolled.hostId})` : 'Not enrolled'}`,
    `Policy:     ${policy.name} (fail-closed: ${policy.failClosed ? 'on' : 'off'})`,
    ...(policyProblem ? [`            ${policyProblem}`] : []),
    `Quarantine: ${heldCount} file(s) held`,
  ]
  // A host scanning with the defaults because its own policy will not load is not healthy either.
  return { exitCode: engine.healthy && !policyProblem ? 0 : 4, data, humanText: lines.join('\n') }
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
  const engine = await probeEngine({ ...ctx.engineOptions, policy: loadHostPolicy(paths.dir) })
  checks.push({
    name: 'engine',
    status: !engine.healthy ? 'fail' : engine.degradedReason ? 'warn' : 'pass',
    detail: engine.unavailable
      ?? (!engine.healthy
        ? `Engine unreachable via ${engine.transport}`
        : engine.coverage === 'baseline'
          ? `${engine.version} scans with the EICAR test signature only, which detects no real malware: ${engine.degradedReason}`
          : `${engine.version} reachable via ${engine.transport}${engine.degradedReason ? `, but ${engine.degradedReason}` : ''}`),
  })

  // 2. Policy validity: both the synced policy and the host's own one must parse.
  const active = resolveHostPolicy(paths.dir)
  const source = { synced: 'synced from the server', local: 'from policy.local.json', default: 'built-in default' }[active.source]
  checks.push(active.problem
    ? { name: 'policy', status: 'fail', detail: active.problem }
    : { name: 'policy', status: 'pass', detail: `Loaded "${active.policy.name}", ${source} (fail-closed: ${active.policy.failClosed ? 'on' : 'off'})` })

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
      const res = await fetchFn(`${enrolled.serverUrl.replace(/\/+$/, '')}/api/health`, { method: 'GET', signal: AbortSignal.timeout(HEALTH_PROBE_TIMEOUT_MS) })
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
