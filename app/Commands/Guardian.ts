// Exposes the Guardian CLI inside the Stacks app as `buddy guardian:*` commands (P10.05),
// delegating directly to `packages/cli` so both entrypoints produce identical JSON and exit codes.
import process from 'node:process'
import { defineCommand } from '@stacksjs/cli'
import {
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
} from '../../packages/cli/src/commands'

function emit(result: CommandResult, json?: boolean): void {
  if (json)
    process.stdout.write(`${JSON.stringify(result.data, null, 2)}\n`)
  else if (result.humanText)
    process.stdout.write(`${result.humanText}\n`)
  process.exitCode = result.exitCode
}

export default defineCommand((cli) => {
  cli
    .command('guardian:scan [...paths]', 'Scan files or directories with the Guardian engine')
    .option('--json', 'Output JSON matching the Guardian ingest schema')
    .option('--format <fmt>', 'Output format: text, json, or sarif')
    .option('--min-severity <level>', 'Minimum severity to report')
    .option('--exclude <glob>', 'Exclude matching paths')
    .option('--threads <n>', 'Worker threads')
    .option('--report', 'Report scan results to the enrolled Guardian server')
    .option('--quarantine', 'Quarantine detected files')
    .option('--socket <path>', 'Unix socket path for zavd or clamd')
    .option('--db <path>', 'Path to compiled .zavdb database')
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
      })
      emit(res, Boolean(options.json) || fmt === 'json' || fmt === 'sarif')
    })

  cli
    .command('guardian:watch [...paths]', 'Watch directories and scan new or changed files')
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
      })
      emit(res, Boolean(options.json))
    })

  cli
    .command('guardian:host', 'Run host security checks')
    .option('--deep', 'Run deep host checks')
    .option('--json', 'Output JSON')
    .option('--format <fmt>', 'Output format: text, json, or sarif')
    .option('--min-severity <level>', 'Minimum severity to report')
    .option('--report', 'Report findings to the enrolled Guardian server')
    .action(async (options: Record<string, unknown>) => {
      const fmt = options.format ? String(options.format) as 'text' | 'json' | 'sarif' : undefined
      const res = await runHostCommand({
        deep: Boolean(options.deep),
        json: Boolean(options.json) || fmt === 'json',
        format: fmt,
        minSeverity: options.minSeverity ? String(options.minSeverity) : undefined,
        report: Boolean(options.report),
      })
      emit(res, Boolean(options.json) || fmt === 'json' || fmt === 'sarif')
    })

  cli
    .command('guardian:audit', 'Audit installed packages for CVE exposure')
    .option('--json', 'Output JSON')
    .option('--format <fmt>', 'Output format: text, json, or cyclonedx')
    .option('--min-severity <level>', 'Minimum severity to report')
    .option('--report', 'Report CVE exposures to the enrolled Guardian server')
    .action(async (options: Record<string, unknown>) => {
      const fmt = options.format ? String(options.format) as 'text' | 'json' | 'cyclonedx' : undefined
      const res = await runAuditCommand({
        json: Boolean(options.json) || fmt === 'json',
        format: fmt,
        minSeverity: options.minSeverity ? String(options.minSeverity) : undefined,
        report: Boolean(options.report),
      })
      emit(res, Boolean(options.json) || fmt === 'json' || fmt === 'cyclonedx')
    })

  cli
    .command('guardian:update', 'Update signed Guardian rule packs and CVE index')
    .option('--json', 'Output JSON')
    .option('--kind <kind>', 'Feed kind: rules, cve, or all')
    .action(async (options: Record<string, unknown>) => {
      const res = await runUpdateCommand({
        json: Boolean(options.json),
        kind: (options.kind as 'rules' | 'cve' | 'all' | undefined) ?? 'all',
      })
      emit(res, Boolean(options.json))
    })

  cli
    .command('guardian:quarantine <action> [id]', 'Manage local quarantine: ls, restore, rm, prune')
    .option('--json', 'Output JSON')
    .option('--override', 'Allow restoring a file whose signature still matches')
    .option('--reason <text>', 'Audit reason')
    .option('--yes', 'Confirm restore, permanent delete, or pruning held blobs')
    .option('--days <n>', 'Age threshold in days for prune (default 30)')
    .option('--include-held', 'Also delete expired held blobs during prune (requires --yes)')
    .action(async (action: string, id: string | undefined, options: Record<string, unknown>) => {
      if (action !== 'ls' && action !== 'restore' && action !== 'rm' && action !== 'prune') {
        emit({ exitCode: 4, data: { error: `Unknown quarantine action "${action}"` }, humanText: 'Expected: ls, restore, rm, or prune.' }, Boolean(options.json))
        return
      }
      const res = await runQuarantineCommand(action, id, {
        json: Boolean(options.json),
        override: Boolean(options.override),
        reason: options.reason ? String(options.reason) : undefined,
        yes: Boolean(options.yes),
        days: options.days !== undefined ? Number(options.days) : undefined,
        includeHeld: Boolean(options.includeHeld),
      })
      emit(res, Boolean(options.json))
    })

  cli
    .command('guardian:daemon <action>', 'Manage Guardian daemon: start, stop, status, install, uninstall')
    .option('--json', 'Output JSON')
    .option('--service-dir <dir>', 'Override service directory')
    .option('--once', 'Run one autonomous heartbeat, spool-flush, and command-poll tick and exit')
    .option('--foreground', 'Run the autonomous daemon loop in the foreground until SIGTERM/SIGINT')
    .option('--interval <ms>', 'Polling interval in milliseconds for --foreground mode')
    .action(async (action: string, options: Record<string, unknown>) => {
      if (!['start', 'stop', 'status', 'install', 'uninstall'].includes(action)) {
        emit({ exitCode: 4, data: { error: `Unknown daemon action "${action}"` }, humanText: 'Expected: start, stop, status, install, or uninstall.' }, Boolean(options.json))
        return
      }
      const res = await runDaemonCommand(action as 'start' | 'stop' | 'status' | 'install' | 'uninstall', {
        json: Boolean(options.json),
        serviceDir: options.serviceDir ? String(options.serviceDir) : undefined,
        once: Boolean(options.once),
        foreground: Boolean(options.foreground),
        intervalMs: options.interval ? Number(options.interval) : undefined,
      })
      emit(res, Boolean(options.json))
    })

  cli
    .command('guardian:status', 'Show Guardian engine, enrolment, policy, and quarantine status')
    .option('--json', 'Output JSON')
    .action(async (options: Record<string, unknown>) => {
      const res = await runStatusCommand({ json: Boolean(options.json) })
      emit(res, Boolean(options.json))
    })

  cli
    .command('guardian:doctor', 'Run host diagnostics across engine, quarantine vault integrity, spool, and enrolment')
    .option('--json', 'Output JSON')
    .action(async (options: Record<string, unknown>) => {
      const res = await runDoctorCommand({ json: Boolean(options.json) })
      emit(res, Boolean(options.json))
    })

  cli
    .command('guardian:enrol <server> [token]', 'Enrol this host with a Guardian server')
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
      })
      emit(res, Boolean(options.json))
    })
})
