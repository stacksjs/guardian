import process from 'node:process'
import { cli } from '@stacksjs/clapp'
import {
  type CliContext,
  type CommandResult,
  runAuditCommand,
  runDaemonCommand,
  runDoctorCommand,
  runEnrolCommand,
  runHostCommand,
  runQuarantineCommand,
  runScanCommand,
  runStatusCommand,
  runUpdateCommand,
  runWatchCommand,
} from './commands'
import { parseDurationMs } from './duration'

function emit(result: CommandResult, json?: boolean): void {
  if (json)
    process.stdout.write(`${JSON.stringify(result.data, null, 2)}\n`)
  else if (result.humanText)
    process.stdout.write(`${result.humanText}\n`)
  process.exitCode = result.exitCode
}

export function createCLI(ctx: CliContext = {}) {
  const defaultCtx: CliContext = {
    stdout: line => process.stdout.write(`${line}\n`),
    stderr: line => process.stderr.write(`${line}\n`),
    ...ctx,
  }

  const app = cli('guardian')
    .version('0.1.0')
    .help()

  app
    .command('scan [...paths]', 'Scan files or directories for malware')
    .option('--json', 'Output structured JSON matching the Guardian ingest schema')
    .option('--format <fmt>', 'Output format: text, json, or sarif')
    .option('--min-severity <level>', 'Minimum severity to report (info, low, medium, high, critical)')
    .option('--exclude <glob>', 'Exclude matching paths (repeatable)')
    .option('--threads <n>', 'Worker thread count')
    .option('--report', 'Send scan results to the enrolled Guardian server')
    .option('--quarantine', 'Move detected files into local quarantine')
    .option('--socket <path>', 'Connect to a running zavd or clamd Unix socket')
    .option('--db <path>', 'Path to compiled .zavdb signature database')
    .action(async (paths: string[], options: Record<string, unknown>) => {
      const fmt = options.format ? String(options.format) as 'text' | 'json' | 'sarif' : undefined
      const res = await runScanCommand(paths, {
        json: Boolean(options.json) || fmt === 'json',
        format: fmt,
        minSeverity: options.minSeverity ? String(options.minSeverity) : undefined,
        exclude: options.exclude as string | string[] | undefined,
        threads: options.threads ? Number(options.threads) : undefined,
        report: Boolean(options.report),
        quarantine: Boolean(options.quarantine),
        socket: options.socket ? String(options.socket) : undefined,
        db: options.db ? String(options.db) : undefined,
      }, defaultCtx)
      emit(res, Boolean(options.json) || fmt === 'json' || fmt === 'sarif')
    })

  app
    .command('watch [...paths]', 'Watch directories and scan new or changed files')
    .option('--json', 'Output NDJSON scan events')
    .option('--quarantine', 'Quarantine detected files automatically')
    .option('--report', 'Report detections to the enrolled Guardian server')
    .option('--exclude <glob>', 'Exclude matching paths')
    .action(async (paths: string[], options: Record<string, unknown>) => {
      const res = await runWatchCommand(paths, {
        json: Boolean(options.json),
        quarantine: Boolean(options.quarantine),
        report: Boolean(options.report),
        exclude: options.exclude as string | string[] | undefined,
      }, defaultCtx)
      emit(res, Boolean(options.json))
    })

  app
    .command('host', 'Run host security checks (wraps zav host)')
    .option('--deep', 'Run deep host inspection checks')
    .option('--json', 'Output JSON')
    .option('--format <fmt>', 'Output format: text, json, or sarif')
    .option('--min-severity <level>', 'Minimum severity to report')
    .option('--report', 'Send findings to the enrolled Guardian server')
    .action(async (options: Record<string, unknown>) => {
      const fmt = options.format ? String(options.format) as 'text' | 'json' | 'sarif' : undefined
      const res = await runHostCommand({
        deep: Boolean(options.deep),
        json: Boolean(options.json) || fmt === 'json',
        format: fmt,
        minSeverity: options.minSeverity ? String(options.minSeverity) : undefined,
        report: Boolean(options.report),
      }, defaultCtx)
      emit(res, Boolean(options.json) || fmt === 'json' || fmt === 'sarif')
    })

  app
    .command('audit', 'Audit installed packages for CVE exposure (wraps zav audit)')
    .option('--json', 'Output JSON')
    .option('--format <fmt>', 'Output format: text, json, or cyclonedx')
    .option('--min-severity <level>', 'Minimum severity to report')
    .option('--report', 'Send CVE exposure inventory to the enrolled Guardian server')
    .option('--cve-index <path>', 'Path to compiled .zavcve index')
    .option('--cve-key <hex>', 'Hex public key for verifying .zavcve index')
    .action(async (options: Record<string, unknown>) => {
      const fmt = options.format ? String(options.format) as 'text' | 'json' | 'cyclonedx' : undefined
      const res = await runAuditCommand({
        json: Boolean(options.json) || fmt === 'json',
        format: fmt,
        minSeverity: options.minSeverity ? String(options.minSeverity) : undefined,
        report: Boolean(options.report),
        cveIndex: options.cveIndex ? String(options.cveIndex) : undefined,
        cveKey: options.cveKey ? String(options.cveKey) : undefined,
      }, defaultCtx)
      emit(res, Boolean(options.json) || fmt === 'json' || fmt === 'cyclonedx')
    })

  app
    .command('update', 'Update signed Guardian rule packs and CVE index from the server')
    .option('--json', 'Output JSON')
    .option('--kind <kind>', 'Feed kind: rules, cve, or all')
    .action(async (options: Record<string, unknown>) => {
      const res = await runUpdateCommand({
        json: Boolean(options.json),
        kind: (options.kind as 'rules' | 'cve' | 'all' | undefined) ?? 'all',
      }, defaultCtx)
      emit(res, Boolean(options.json))
    })

  app
    .command('quarantine <action> [id]', 'Manage local quarantine: ls, restore <id>, rm <id>, prune')
    .option('--json', 'Output JSON')
    .option('--override', 'Allow restoring a file whose signature still matches')
    .option('--reason <text>', 'Audit reason for restore or permanent delete')
    .option('--yes', 'Confirm restore, permanent delete, or pruning held blobs')
    .option('--days <n>', 'Age threshold in days for prune (default 30)')
    .option('--include-held', 'Also delete expired held blobs during prune (requires --yes)')
    .option('--include-orphans', 'Also delete .quar blobs no record names during prune (requires --yes)')
    .action(async (action: string, id: string | undefined, options: Record<string, unknown>) => {
      if (action !== 'ls' && action !== 'restore' && action !== 'rm' && action !== 'prune') {
        emit({ exitCode: 4, data: { error: `Unknown quarantine action "${action}"` }, humanText: 'Expected quarantine action: ls, restore, rm, or prune.' }, Boolean(options.json))
        return
      }
      const res = await runQuarantineCommand(action, id, {
        json: Boolean(options.json),
        override: Boolean(options.override),
        reason: options.reason ? String(options.reason) : undefined,
        yes: Boolean(options.yes),
        days: options.days !== undefined ? Number(options.days) : undefined,
        includeHeld: Boolean(options.includeHeld),
        includeOrphans: Boolean(options.includeOrphans),
      }, defaultCtx)
      emit(res, Boolean(options.json))
    })

  app
    .command('daemon <action>', 'Manage Guardian daemon: start, stop, status, install, uninstall')
    .option('--json', 'Output JSON')
    .option('--service-dir <dir>', 'Override service directory for install/uninstall')
    .option('--once', 'Run one autonomous heartbeat, spool-flush, and command-poll tick and exit')
    .option('--foreground', 'Run the autonomous daemon loop in the foreground until SIGTERM/SIGINT')
    .option('--interval <duration>', 'Polling interval for --foreground: milliseconds, or 500ms, 30s, 5m, 1h (default 30s)')
    .action(async (action: string, options: Record<string, unknown>) => {
      if (!['start', 'stop', 'status', 'install', 'uninstall'].includes(action)) {
        emit({ exitCode: 4, data: { error: `Unknown daemon action "${action}"` }, humanText: 'Expected daemon action: start, stop, status, install, or uninstall.' }, Boolean(options.json))
        return
      }
      const intervalMs = options.interval === undefined ? undefined : parseDurationMs(String(options.interval))
      if (intervalMs === null || (intervalMs !== undefined && intervalMs < 1000)) {
        emit({ exitCode: 4, data: { error: `Invalid --interval "${String(options.interval)}"` }, humanText: 'Error: --interval takes milliseconds or a duration such as 30s or 5m, of at least one second.' }, Boolean(options.json))
        return
      }
      const res = await runDaemonCommand(action as 'start' | 'stop' | 'status' | 'install' | 'uninstall', {
        json: Boolean(options.json),
        serviceDir: options.serviceDir ? String(options.serviceDir) : undefined,
        once: Boolean(options.once),
        foreground: Boolean(options.foreground),
        intervalMs,
      }, defaultCtx)
      emit(res, Boolean(options.json))
    })

  app
    .command('status', 'Show Guardian engine, enrolment, policy, and quarantine status')
    .option('--json', 'Output JSON')
    .action(async (options: Record<string, unknown>) => {
      const res = await runStatusCommand({ json: Boolean(options.json) }, defaultCtx)
      emit(res, Boolean(options.json))
    })

  app
    .command('doctor', 'Run operational diagnostics across engine, quarantine integrity, spool, and server health')
    .option('--json', 'Output JSON')
    .action(async (options: Record<string, unknown>) => {
      const res = await runDoctorCommand({ json: Boolean(options.json) }, defaultCtx)
      emit(res, Boolean(options.json))
    })

  app
    .command('enrol <server> [token]', 'Enrol this host with a Guardian server using a single-use token')
    .option('--token-stdin', 'Read the token from standard input, so it is not in the process list or shell history')
    .option('--allow-insecure-http', 'Enrol over plaintext http with a server other than this machine')
    .option('--json', 'Output JSON')
    .option('--name <hostname>', 'Override host name')
    .option('--role <role>', 'Host role: server or desktop')
    .action(async (server: string, token: string | undefined, options: Record<string, unknown>) => {
      const res = await runEnrolCommand(server, token, {
        json: Boolean(options.json),
        name: options.name ? String(options.name) : undefined,
        role: options.role as 'server' | 'desktop' | undefined,
        tokenStdin: Boolean(options.tokenStdin),
        allowInsecureHttp: Boolean(options.allowInsecureHttp),
      }, defaultCtx)
      emit(res, Boolean(options.json))
    })

  return app
}

export * from './commands'
export * from './daemon-instance'
export * from './daemon-loop'
export * from './service'
export * from './duration'
export * from './host-policy'
