/** The `guardian scan` command. */
import * as path from 'node:path'
import {
  createScanReport,
  type DetectionReport,
  detectionsToSarif,
  EngineClient,
  EngineUnavailableError,
  exitCodeForSeverity,
  GuardianApiClient,
  loadEnrolmentConfig,
  maxSeverity,
  quarantineDetections,
  QuarantineStore,
  type SarifLog,
  type ScanReport,
  severityRank,
} from '@guardian/core'
import { resolveHostPolicy } from '../host-policy'
import { type CliContext, commandError, type CommandResult, resolvePaths } from './context'
import { formatBytes } from './format'
import { deliverReport, deliveryLine, NOT_ENROLLED_FOR_REPORT, type ReportDelivery } from './report-delivery'
import { minSeverityError, parseMinSeverity } from './severity'

/** How often scan progress is redrawn: often enough to look live, rarely enough to cost nothing. */
const PROGRESS_INTERVAL_MS = 100

/** What a scan that matched nothing may say: "Clean" only when every file was scanned for malware. */
function nothingFound(report: ScanReport, baseline: boolean): string {
  if (report.infected > 0)
    return 'Nothing at or above the severity asked for'
  const unscanned = report.limited + report.errors
  if (unscanned > 0)
    return `Incomplete: ${unscanned} file(s) could not be fully scanned; nothing was found in the rest`
  return baseline ? 'No EICAR test file; not scanned for real malware' : 'Clean'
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
  /** Accept a signature database with no signature, as one compiled on this host is. */
  allowUnsigned?: boolean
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
    ...(options.allowUnsigned ? { allowUnsignedDb: true } : {}),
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
      const detections: DetectionReport[] = verdict.outcome === 'infected'
        ? [{
            path: '<stdin>',
            signature: verdict.signature ?? 'Unknown.Signature',
            source: verdict.source,
            severity: 'high',
            sha256,
            action: 'reported',
          }]
        : []
      // As for a file: a scan that a limit stopped, or that failed, scanned nothing.
      const scanned = verdict.outcome === 'clean' || verdict.outcome === 'infected'
      report = createScanReport({
        target: '<stdin>',
        trigger: 'manual',
        startedAt,
        finishedAt: new Date().toISOString(),
        files: scanned ? 1 : 0,
        bytes: scanned ? rawBytes.byteLength : 0,
        limited: verdict.outcome === 'limited' ? 1 : 0,
        errors: verdict.outcome === 'error' ? 1 : 0,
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

    const notQuarantined = options.quarantine ? quarantineDetections(new QuarantineStore(paths.quarantineDir), report) : []
    for (const failure of notQuarantined)
      ctx.stderr?.(`Error: ${failure.path} was not quarantined: ${failure.error}`)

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
    // file that could not be read, or a limit that stopped every scan, when nothing was found:
    // the scan cannot call those clean. A detection's severity still says more than either does.
    const inconclusive = report.errors > 0 || (report.limited > 0 && report.files === 0)
    const exitCode = delivery?.status === 'failed' ? 4 : exitCodeForSeverity(worst, inconclusive && worst === null)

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
      lines.push(`Result:     ${nothingFound(report, coverage.mode === 'baseline')}`)
    }
    if (delivery?.status === 'sent')
      lines.push(`Reported:   ${delivery.result.created} created, ${delivery.result.replayed} replayed`)
    else if (delivery)
      lines.push(deliveryLine(delivery)!)

    return {
      exitCode,
      data: { ...report, ...(reported ? { reported } : {}), ...(notQuarantined.length > 0 ? { notQuarantined } : {}) } as any,
      humanText: lines.join('\n'),
    }
  }
  finally {
    await engine.close()
  }
}
