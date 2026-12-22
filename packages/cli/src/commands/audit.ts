/** The `guardian audit` command. */
import * as fs from 'node:fs'
import {
  type CveAuditReport,
  cveExposuresToCycloneDxVex,
  EngineClient,
  exitCodeForSeverity,
  GuardianApiClient,
  loadEnrolmentConfig,
  maxSeverity,
  type Severity,
  severityRank,
  ZavToolError,
} from '@guardian/core'
import { feedInstallPath } from '../feeds'
import { type CliContext, commandError, type CommandResult, resolvePaths } from './context'
import {
  deliverReport,
  deliveryData,
  deliveryLine,
  NOT_ENROLLED_FOR_REPORT,
  type ReportDelivery,
} from './report-delivery'
import { minSeverityError, parseMinSeverity } from './severity'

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
