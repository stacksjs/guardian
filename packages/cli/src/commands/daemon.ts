/** The `guardian daemon` command. */
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { EngineClientOptions } from '@guardian/core'
import { claimDaemonInstance, DaemonRunningError, runningDaemon, stopDaemonInstance } from '../daemon-instance'
import { type DaemonTickSummary, GuardianDaemonAgent } from '../daemon-loop'
import { resolveHostPolicy } from '../host-policy'
import {
  activateDaemonService,
  deactivateDaemonService,
  installDaemonService,
  runServiceCommand as runServiceCommandDefault,
  uninstallDaemonService,
} from '../service'
import { type CliContext, type CommandResult, resolvePaths } from './context'
import { probeEngine } from './engine-probe'

/**
 * Close the data directory to other users. New ones are created private; one from an earlier
 * version may not be. Only a directory that already holds Guardian's own files is changed, so
 * pointing GUARDIAN_DATA_DIR at some other directory does not change that one's permissions.
 */
function tightenDataDir(dir: string): void {
  const stat = fs.statSync(dir)
  const ours = ['enrolment.json', 'quarantine', 'spool'].some(name => fs.existsSync(path.join(dir, name)))
  if (process.platform !== 'win32' && ours && stat.uid === process.getuid?.() && (stat.mode & 0o077) !== 0)
    fs.chmodSync(dir, stat.mode & 0o700)
}

/** Log a tick's error when it differs from the last tick's, and its end, not every 30 seconds. */
export function tickLogger(log: (line: string) => void): (tick: Pick<DaemonTickSummary, 'timestamp' | 'error'>) => void {
  let last: string | undefined
  return ({ timestamp, error }) => {
    if (error !== last)
      log(`${timestamp} ${error ? `Error: ${error}` : 'Recovered: the last tick had no errors.'}`)
    last = error
  }
}

export async function runDaemonCommand(
  action: 'start' | 'stop' | 'status' | 'install' | 'uninstall',
  options: {
    json?: boolean
    serviceDir?: string
    platform?: 'darwin' | 'linux'
    once?: boolean
    foreground?: boolean
    intervalMs?: number
    /** The signature database, or the zavd or clamd socket, the daemon scans with. */
    db?: string
    socket?: string
    /** Accept a signature database with no signature, as one compiled on this host is. */
    allowUnsigned?: boolean
    signal?: AbortSignal
  } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  fs.mkdirSync(paths.dir, { recursive: true, mode: 0o700 })
  tightenDataDir(paths.dir)
  const engineOptions: EngineClientOptions = {
    ...ctx.engineOptions,
    ...(options.db ? { dbPath: path.resolve(options.db) } : {}),
    ...(options.socket ? { socketPath: path.resolve(options.socket) } : {}),
    ...(options.allowUnsigned ? { allowUnsignedDb: true } : {}),
  }

  if (action === 'install') {
    // The service manager starts the daemon without this shell's environment, so the engine it is
    // to use is written into the service itself.
    const env = ctx.env ?? process.env
    const db = options.db ?? (options.socket ? undefined : env.GUARDIAN_ZAV_DB?.trim())
    const allowUnsigned = options.allowUnsigned || env.ZAV_ALLOW_UNSIGNED === '1'
    const engineArgs = [
      ...(db ? ['--db', path.resolve(db), ...(allowUnsigned ? ['--allow-unsigned'] : [])] : []),
      ...(options.socket ? ['--socket', path.resolve(options.socket)] : []),
    ]
    if (engineArgs.length === 0)
      ctx.stderr?.('Warning: the service has no signature database, so it detects the EICAR test file only and no real malware. Install it again with --db <file.zavdb> or --socket <path>.')
    let res: ReturnType<typeof installDaemonService>
    try {
      res = installDaemonService({ platform: options.platform, serviceDir: options.serviceDir ?? ctx.defaultServiceDir, dataDir: paths.dir, engineArgs })
    }
    catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EACCES')
        throw err
      return { exitCode: 4, data: { error: (err as Error).message }, humanText: `Error: not permitted to write the service file (${(err as Error).message}); install it as root, or with --service-dir.` }
    }
    const written = res.changed ? `Installed daemon service at ${res.servicePath}` : `Daemon service already up to date at ${res.servicePath}`
    // A service in a directory of the operator's choosing is not one the service manager loads.
    if (options.serviceDir)
      return { exitCode: 0, data: { ...res, started: false }, humanText: `${written}; not started, since --service-dir was given.` }
    const activation = activateDaemonService(res, { run: ctx.runServiceCommand })
    if (!activation.ok) {
      return {
        exitCode: 4,
        data: { ...res, started: false, activation, error: `the daemon service could not be started: ${activation.error}` },
        humanText: `Error: ${written}, but it could not be started: ${activation.error}`,
      }
    }
    return {
      exitCode: 0,
      data: { ...res, started: true, activation },
      humanText: activation.commands.length > 0 ? `${written} and started it.` : `${written}; it is already running.`,
    }
  }

  if (action === 'uninstall') {
    // Stop and unload it first: a service whose file is gone keeps running until the next boot.
    if (!options.serviceDir) {
      const deactivation = deactivateDaemonService({ platform: options.platform, run: ctx.runServiceCommand })
      if (!deactivation.ok)
        return { exitCode: 4, data: { removed: false, deactivation, error: `the daemon service could not be stopped: ${deactivation.error}` }, humanText: `Error: the daemon service could not be stopped: ${deactivation.error}` }
    }
    const res = uninstallDaemonService({
      platform: options.platform,
      serviceDir: options.serviceDir ?? ctx.defaultServiceDir,
    })
    if (res.removed && !options.serviceDir && (options.platform ?? process.platform) !== 'darwin')
      (ctx.runServiceCommand ?? runServiceCommandDefault)(['systemctl', 'daemon-reload'])
    return {
      exitCode: 0,
      data: res,
      humanText: res.removed
        ? `Stopped and removed daemon service at ${res.servicePath}`
        : `No daemon service installed at ${res.servicePath}`,
    }
  }

  if (action === 'status') {
    const daemon = runningDaemon(paths.pidFile, ctx.processStartedAt)
    // This command's own engine, opened as the daemon opens its: the running daemon may have been
    // started with another one.
    const engine = await probeEngine({ ...engineOptions, policy: resolveHostPolicy(paths.dir).policy })
    const why = engine.unavailable ?? engine.degradedReason
    return {
      exitCode: 0,
      data: { running: daemon !== null, pid: daemon?.pid ?? null, engineHealthy: engine.healthy, coverage: engine.coverage, degradedReason: why },
      humanText: `${daemon ? `Guardian daemon running (pid ${daemon.pid})` : 'Guardian daemon is stopped'}. Engine: ${engine.summary}${why ? ` (${why})` : ''}.`,
    }
  }

  if (action === 'stop') {
    const outcome = await stopDaemonInstance(paths.pidFile, { startedAt: ctx.processStartedAt, signal: ctx.signalDaemon })
    switch (outcome.state) {
      case 'not-running':
        return {
          exitCode: 0,
          data: { stopped: false, reason: 'not running', removedStalePidFile: outcome.removedStale },
          humanText: outcome.removedStale
            ? 'Guardian daemon is not running; removed a pid file that named no running daemon, and signalled nothing.'
            : 'Guardian daemon is not running.',
        }
      case 'stopped':
        return { exitCode: 0, data: { stopped: true, pid: outcome.pid }, humanText: `Stopped Guardian daemon (pid ${outcome.pid}).` }
      case 'not-permitted':
        return {
          exitCode: 4,
          data: { stopped: false, pid: outcome.pid, error: 'not permitted to signal the daemon' },
          humanText: `Error: the daemon (pid ${outcome.pid}) belongs to another user; stop it as that user, or through its service manager.`,
        }
      case 'unverified':
        return {
          exitCode: 4,
          data: { stopped: false, pid: outcome.pid, error: 'the recorded process could not be confirmed to be the daemon' },
          humanText: `Error: process ${outcome.pid} is running, but the system did not say when it started, so it may not be the daemon and was not signalled. Stop it through its service manager.`,
        }
      case 'still-running':
        return {
          exitCode: 4,
          data: { stopped: false, pid: outcome.pid, error: 'the daemon did not stop' },
          humanText: `Error: the daemon (pid ${outcome.pid}) was asked to stop but is still running.`,
        }
    }
  }

  // action === 'start': run autonomous daemon loop (`--foreground`), single tick (`--once`),
  // or quick startup/PID registration for non-blocking CLI invocation.
  if (options.once) {
    // One tick at a time per data directory: a tick beside the running daemon's would poll the
    // same commands and flush the same spool.
    let release: () => void
    try {
      release = claimDaemonInstance(paths.pidFile, ctx.processStartedAt)
    }
    catch (error) {
      if (!(error instanceof DaemonRunningError))
        throw error
      return {
        exitCode: 4,
        data: { started: false, error: error.message, pid: error.pid },
        humanText: `Error: ${error.message}; its next tick does the same work.`,
      }
    }
    const agent = new GuardianDaemonAgent({
      dataDir: paths.dir,
      engineOptions,
      fetchImpl: ctx.fetchImpl,
    })
    let summary: Awaited<ReturnType<GuardianDaemonAgent['runTick']>>
    try {
      summary = await agent.runTick()
      await agent.stop()
    }
    finally {
      release()
    }
    return {
      exitCode: 0,
      data: { started: true, mode: 'once', tick: summary },
      humanText: `Guardian daemon tick completed (heartbeat: ${summary.heartbeatOk ? 'ok' : 'offline'}, spooled flushed: ${summary.spool.flushed}, refused: ${summary.spool.rejected}, commands: ${summary.commandsExecuted.length}).`,
    }
  }

  if (options.foreground) {
    const agent = new GuardianDaemonAgent({
      dataDir: paths.dir,
      intervalMs: options.intervalMs,
      engineOptions,
      fetchImpl: ctx.fetchImpl,
      processStartedAt: ctx.processStartedAt,
      onTick: tickLogger(line => ctx.stderr?.(line)),
    })
    try {
      await agent.start()
    }
    catch (error) {
      if (!(error instanceof DaemonRunningError))
        throw error
      await agent.stop()
      return { exitCode: 4, data: { started: false, error: error.message, pid: error.pid }, humanText: `Error: ${error.message}.` }
    }
    await new Promise<void>((resolve) => {
      const shutdown = () => {
        process.off('SIGTERM', shutdown)
        process.off('SIGINT', shutdown)
        void agent.stop().then(resolve)
      }
      process.on('SIGTERM', shutdown)
      process.on('SIGINT', shutdown)
      // A signal that fired during the first tick would never call a listener added now.
      if (options.signal?.aborted)
        shutdown()
      else
        options.signal?.addEventListener('abort', shutdown, { once: true })
    })
    return {
      exitCode: 0,
      data: { started: true, mode: 'foreground', stoppedGracefully: true },
      humanText: 'Guardian daemon shut down gracefully.',
    }
  }

  // Plain `start` used to write a pid file and exit, which looked like a running daemon to
  // `status` and made launchd restart it every ten seconds without a single tick running.
  return {
    exitCode: 4,
    data: { error: 'Choose how to run the daemon' },
    humanText: [
      'The daemon runs under a service manager or in this terminal:',
      '  guardian daemon install          install it as a launchd or systemd service',
      '  guardian daemon start --foreground   run the loop here until Ctrl-C',
      '  guardian daemon start --once         run a single tick and exit',
    ].join('\n'),
  }
}
