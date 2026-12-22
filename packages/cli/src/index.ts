import process from 'node:process'
import { GUARDIAN_VERSION } from '@guardian/core'
import { type CLI, cli } from '@stacksjs/clapp'
import {
  type CliContext,
  type CommandResult,
  commandError,
  processCliContext,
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
  writeCommandResult,
} from './commands'
import { parseDurationMs } from './duration'

export interface RegisterOptions {
  /** Put before every command name: '' for the `guardian` binary, 'guardian:' inside buddy. */
  prefix?: string
  ctx?: CliContext
}

/**
 * Register Guardian's commands on a clapp CLI. The standalone `guardian` binary and the
 * `buddy guardian:*` commands both come from here, so they take the same flags and print the
 * same output.
 */
export function registerGuardianCommands(app: CLI, options: RegisterOptions = {}): CLI {
  const prefix = options.prefix ?? ''
  const ctx = processCliContext(options.ctx)

  /** Run a command and print its result; an unexpected failure is an error result, not a stack trace. */
  const run = async (json: boolean, command: () => Promise<CommandResult>): Promise<void> => {
    let result: CommandResult
    try {
      result = await command()
    }
    catch (err) {
      result = commandError(err instanceof Error ? err.message : String(err))
    }
    process.exitCode = writeCommandResult(result, json, ctx)
  }

  app
    .command(`${prefix}scan [...paths]`, 'Scan files or directories for malware')
    .option('--json', 'Output structured JSON matching the Guardian ingest schema')
    .option('--format <fmt>', 'Output format: text, json, or sarif')
    .option('--min-severity <level>', 'Minimum severity to report (info, low, medium, high, critical)')
    .option('--exclude <glob>', 'Exclude matching paths (repeatable)')
    .option('--report', 'Send scan results to the enrolled Guardian server')
    .option('--quarantine', 'Move detected files into local quarantine')
    .option('--socket <path>', 'Connect to a running zavd or clamd Unix socket')
    .option('--db <path>', 'Path to compiled .zavdb signature database')
    .option('--allow-unsigned', 'Accept a database with no signature, as one compiled on this host is')
    .action(async (paths: string[], opts: Record<string, unknown>) => {
      const fmt = opts.format ? String(opts.format) as 'text' | 'json' | 'sarif' : undefined
      await run(Boolean(opts.json) || fmt === 'json' || fmt === 'sarif', () => runScanCommand(paths, {
        json: Boolean(opts.json) || fmt === 'json',
        format: fmt,
        minSeverity: opts.minSeverity ? String(opts.minSeverity) : undefined,
        exclude: opts.exclude as string | string[] | undefined,
        report: Boolean(opts.report),
        quarantine: Boolean(opts.quarantine),
        socket: opts.socket ? String(opts.socket) : undefined,
        db: opts.db ? String(opts.db) : undefined,
        allowUnsigned: Boolean(opts.allowUnsigned),
      }, ctx))
    })

  app
    .command(`${prefix}watch [...paths]`, 'Watch directories and scan new or changed files')
    .option('--json', 'Output NDJSON scan events')
    .option('--quarantine', 'Quarantine detected files automatically')
    .option('--report', 'Report detections to the enrolled Guardian server')
    .option('--exclude <glob>', 'Exclude matching paths')
    .action(async (paths: string[], opts: Record<string, unknown>) => {
      // Ctrl-C or a service stop ends the watch, which then prints what it saw.
      const stop = new AbortController()
      const onSignal = (): void => stop.abort()
      process.once('SIGINT', onSignal)
      process.once('SIGTERM', onSignal)
      try {
        await run(Boolean(opts.json), () => runWatchCommand(paths, {
          json: Boolean(opts.json),
          quarantine: Boolean(opts.quarantine),
          report: Boolean(opts.report),
          exclude: opts.exclude as string | string[] | undefined,
          signal: stop.signal,
        }, ctx))
      }
      finally {
        process.off('SIGINT', onSignal)
        process.off('SIGTERM', onSignal)
      }
    })

  app
    .command(`${prefix}host`, 'Run host security checks (wraps zav host)')
    .option('--deep', 'Run deep host inspection checks')
    .option('--json', 'Output JSON')
    .option('--format <fmt>', 'Output format: text, json, or sarif')
    .option('--min-severity <level>', 'Minimum severity to report')
    .option('--report', 'Send findings to the enrolled Guardian server')
    .action(async (opts: Record<string, unknown>) => {
      const fmt = opts.format ? String(opts.format) as 'text' | 'json' | 'sarif' : undefined
      await run(Boolean(opts.json) || fmt === 'json' || fmt === 'sarif', () => runHostCommand({
        deep: Boolean(opts.deep),
        json: Boolean(opts.json) || fmt === 'json',
        format: fmt,
        minSeverity: opts.minSeverity ? String(opts.minSeverity) : undefined,
        report: Boolean(opts.report),
      }, ctx))
    })

  app
    .command(`${prefix}audit`, 'Audit installed packages for CVE exposure (wraps zav audit)')
    .option('--json', 'Output JSON')
    .option('--format <fmt>', 'Output format: text, json, or cyclonedx')
    .option('--min-severity <level>', 'Minimum severity to report')
    .option('--report', 'Send CVE exposure inventory to the enrolled Guardian server')
    .option('--cve-index <path>', 'Path to compiled .zavcve index')
    .option('--cve-key <hex>', 'Hex public key for verifying .zavcve index')
    .action(async (opts: Record<string, unknown>) => {
      const fmt = opts.format ? String(opts.format) as 'text' | 'json' | 'cyclonedx' : undefined
      await run(Boolean(opts.json) || fmt === 'json' || fmt === 'cyclonedx', () => runAuditCommand({
        json: Boolean(opts.json) || fmt === 'json',
        format: fmt,
        minSeverity: opts.minSeverity ? String(opts.minSeverity) : undefined,
        report: Boolean(opts.report),
        cveIndex: opts.cveIndex ? String(opts.cveIndex) : undefined,
        cveKey: opts.cveKey ? String(opts.cveKey) : undefined,
      }, ctx))
    })

  app
    .command(`${prefix}update`, 'Update signed Guardian rule packs and CVE index from the server')
    .option('--json', 'Output JSON')
    .option('--kind <kind>', 'Feed kind: rules, cve, or all')
    .action(async (opts: Record<string, unknown>) => {
      await run(Boolean(opts.json), () => runUpdateCommand({
        json: Boolean(opts.json),
        kind: (opts.kind as 'rules' | 'cve' | 'all' | undefined) ?? 'all',
      }, ctx))
    })

  app
    .command(`${prefix}quarantine <action> [id]`, 'Manage local quarantine: ls, restore <id>, rm <id>, prune')
    .option('--json', 'Output JSON')
    .option('--override', 'Allow restoring a file whose signature still matches')
    .option('--reason <text>', 'Audit reason for restore or permanent delete')
    .option('--yes', 'Confirm restore, permanent delete, or pruning held blobs')
    .option('--days <n>', 'Age threshold in days for prune (default 30)')
    .option('--include-held', 'Also delete expired held blobs during prune (requires --yes)')
    .option('--include-orphans', 'Also delete .quar blobs no record names during prune (requires --yes)')
    .action(async (action: string, id: string | undefined, opts: Record<string, unknown>) => {
      await run(Boolean(opts.json), async () => {
        if (action !== 'ls' && action !== 'restore' && action !== 'rm' && action !== 'prune')
          return commandError(`unknown quarantine action "${action}"; use ls, restore, rm or prune.`)
        return runQuarantineCommand(action, id, {
          json: Boolean(opts.json),
          override: Boolean(opts.override),
          reason: opts.reason ? String(opts.reason) : undefined,
          yes: Boolean(opts.yes),
          days: opts.days !== undefined ? Number(opts.days) : undefined,
          includeHeld: Boolean(opts.includeHeld),
          includeOrphans: Boolean(opts.includeOrphans),
        }, ctx)
      })
    })

  app
    .command(`${prefix}daemon <action>`, 'Manage Guardian daemon: start, stop, status, install, uninstall')
    .option('--json', 'Output JSON')
    .option('--service-dir <dir>', 'Override service directory for install/uninstall')
    .option('--db <path>', 'Signature database (.zavdb) the daemon scans with; install writes it into the service')
    .option('--allow-unsigned', 'Accept a database with no signature, as one compiled on this host is')
    .option('--socket <path>', 'Scan through a running zavd or clamd Unix socket instead')
    .option('--once', 'Run one autonomous heartbeat, spool-flush, and command-poll tick and exit')
    .option('--foreground', 'Run the autonomous daemon loop in the foreground until SIGTERM/SIGINT')
    .option('--interval <duration>', 'Polling interval for --foreground: milliseconds, or 500ms, 30s, 5m, 1h (default 30s)')
    .action(async (action: string, opts: Record<string, unknown>) => {
      await run(Boolean(opts.json), async () => {
        if (!['start', 'stop', 'status', 'install', 'uninstall'].includes(action))
          return commandError(`unknown daemon action "${action}"; use start, stop, status, install or uninstall.`)
        const intervalMs = opts.interval === undefined ? undefined : parseDurationMs(String(opts.interval))
        if (intervalMs === null || (intervalMs !== undefined && intervalMs < 1000))
          return commandError(`--interval "${String(opts.interval)}" is not a duration of at least one second, such as 30s or 5m.`)
        return runDaemonCommand(action as 'start' | 'stop' | 'status' | 'install' | 'uninstall', {
          json: Boolean(opts.json),
          serviceDir: opts.serviceDir ? String(opts.serviceDir) : undefined,
          once: Boolean(opts.once),
          foreground: Boolean(opts.foreground),
          db: opts.db ? String(opts.db) : undefined,
          allowUnsigned: Boolean(opts.allowUnsigned),
          socket: opts.socket ? String(opts.socket) : undefined,
          intervalMs,
        }, ctx)
      })
    })

  app
    .command(`${prefix}status`, 'Show Guardian engine, enrolment, policy, and quarantine status')
    .option('--json', 'Output JSON')
    .action(async (opts: Record<string, unknown>) => {
      await run(Boolean(opts.json), () => runStatusCommand({ json: Boolean(opts.json) }, ctx))
    })

  app
    .command(`${prefix}doctor`, 'Run operational diagnostics across engine, quarantine integrity, spool, and server health')
    .option('--json', 'Output JSON')
    .action(async (opts: Record<string, unknown>) => {
      await run(Boolean(opts.json), () => runDoctorCommand({ json: Boolean(opts.json) }, ctx))
    })

  app
    .command(`${prefix}enrol <server> [token]`, 'Enrol this host with a Guardian server using a single-use token')
    .option('--token-stdin', 'Read the token from standard input, so it is not in the process list or shell history')
    .option('--allow-insecure-http', 'Enrol over plaintext http with a server other than this machine')
    .option('--json', 'Output JSON')
    .option('--name <hostname>', 'Override host name')
    .option('--role <role>', 'Host role: server or desktop')
    .action(async (server: string, token: string | undefined, opts: Record<string, unknown>) => {
      await run(Boolean(opts.json), () => runEnrolCommand(server, token, {
        json: Boolean(opts.json),
        name: opts.name ? String(opts.name) : undefined,
        role: opts.role as 'server' | 'desktop' | undefined,
        tokenStdin: Boolean(opts.tokenStdin),
        allowInsecureHttp: Boolean(opts.allowInsecureHttp),
      }, ctx))
    })

  return app
}

export function createCLI(ctx: CliContext = {}): CLI {
  return registerGuardianCommands(cli('guardian').version(GUARDIAN_VERSION).help(), { ctx })
}

export * from './commands'
export * from './daemon-instance'
export * from './daemon-loop'
export * from './service'
export * from './duration'
export * from './host-policy'
