/** The `guardian scan` command. */
import * as fs from 'node:fs'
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
