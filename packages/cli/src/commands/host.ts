/** The `guardian host` command. */
import {
  EngineClient,
  exitCodeForSeverity,
  findingsToSarif,
  GuardianApiClient,
  type HostCheckReport,
  loadEnrolmentConfig,
  maxSeverity,
  severityRank,
  ZavToolError,
} from '@guardian/core'
import { type CliContext, commandError, type CommandResult, resolvePaths } from './context'
import {
  deliverReport,
  deliveryData,
  deliveryLine,
  NOT_ENROLLED_FOR_REPORT,
  type ReportDelivery,
} from './report-delivery'
import { minSeverityError, parseMinSeverity } from './severity'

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
