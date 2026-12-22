/** The `guardian watch` command. */
import * as fs from 'node:fs'
import * as path from 'node:path'
import {
  type DetectionReport,
  EngineClient,
  EngineUnavailableError,
  exitCodeForSeverity,
  GuardianApiClient,
  loadEnrolmentConfig,
  maxSeverity,
  quarantineDetections,
  QuarantineStore,
} from '@guardian/core'
import { resolveHostPolicy } from '../host-policy'
import { type CliContext, commandError, type CommandResult, resolvePaths } from './context'
import { deliverReport, NOT_ENROLLED_FOR_REPORT } from './report-delivery'

export interface WatchCommandOptions {
  json?: boolean
  quarantine?: boolean
  report?: boolean
  exclude?: string | string[]
  debounceMs?: number
  signal?: AbortSignal
  maxEvents?: number
}

export interface WatchResult {
  watchedPaths: string[]
  eventsProcessed: number
  detections: DetectionReport[]
  /** Files that could not be scanned to the end: a limit stopped the scan, or it failed. */
  limited: number
  errors: number
  /** With --report: the detections sent, queued offline, and refused. */
  reported?: { sent: number, queued: number, failed: number }
}

export async function runWatchCommand(
  targets: string[],
  options: WatchCommandOptions = {},
  ctx: CliContext = {},
): Promise<CommandResult<WatchResult>> {
  const empty = (): WatchResult => ({ watchedPaths: [], eventsProcessed: 0, detections: [], limited: 0, errors: 0 })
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
  let limited = 0
  let errors = 0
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
          limited += report.limited
          // A file removed while it was being looked at is not one that could not be scanned.
          if (report.errors > 0 && fs.existsSync(fullPath)) {
            errors += report.errors
            ctx.stderr?.(`Error: ${fullPath} could not be scanned.`)
          }
          if (report.detections.length > 0) {
            if (options.quarantine) {
              for (const failure of quarantineDetections(new QuarantineStore(paths.quarantineDir), report))
                ctx.stderr?.(`Error: ${failure.path} was not quarantined: ${failure.error}`)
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
    else
      ctx.stderr?.(`Watching ${resolvedTargets.join(', ')}. Press Ctrl-C to stop.`)
  })

  await engine.close()
  const worst = maxSeverity(detections.map(d => d.severity))
  const unscanned = limited + errors > 0 ? ` ${limited + errors} file(s) could not be fully scanned.` : ''
  const reportLine = api ? ` Reported ${reported.sent}, queued ${reported.queued} offline, ${reported.failed} not delivered.` : ''
  return {
    // As for a scan: a detection that was to be reported and was not is an error, and so is a
    // file that could not be scanned when nothing was found.
    exitCode: reported.failed > 0 ? 4 : exitCodeForSeverity(worst, errors > 0 && worst === null),
    data: { watchedPaths: resolvedTargets, eventsProcessed, detections, limited, errors, ...(api ? { reported } : {}) },
    humanText: `Watched ${resolvedTargets.join(', ')}: ${eventsProcessed} event(s), ${detections.length} detection(s).${unscanned}${reportLine}`,
  }
}
