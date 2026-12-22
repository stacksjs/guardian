/** The `guardian daemon` command. */
import * as fs from 'node:fs'
import { EngineClient } from '@guardian/core'
import { claimDaemonInstance, DaemonRunningError, runningDaemon, stopDaemonInstance } from '../daemon-instance'
import { GuardianDaemonAgent } from '../daemon-loop'
import {
  activateDaemonService,
  deactivateDaemonService,
  installDaemonService,
  runServiceCommand as runServiceCommandDefault,
  uninstallDaemonService,
} from '../service'
import { type CliContext, type CommandResult, resolvePaths } from './context'

export async function runDaemonCommand(
  action: 'start' | 'stop' | 'status' | 'install' | 'uninstall',
  options: {
    json?: boolean
    serviceDir?: string
    platform?: 'darwin' | 'linux'
    once?: boolean
    foreground?: boolean
    intervalMs?: number
    signal?: AbortSignal
  } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  fs.mkdirSync(paths.dir, { recursive: true, mode: 0o700 })

  if (action === 'install') {
    let res: ReturnType<typeof installDaemonService>
    try {
      res = installDaemonService({ platform: options.platform, serviceDir: options.serviceDir, dataDir: paths.dir })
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
        data: { ...res, started: false, activation },
        humanText: `${written}, but it could not be started: ${activation.error}`,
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
        return { exitCode: 4, data: { removed: false, deactivation }, humanText: `Error: the daemon service could not be stopped: ${deactivation.error}` }
    }
    const res = uninstallDaemonService({
      platform: options.platform,
      serviceDir: options.serviceDir,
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
    const engine = new EngineClient(ctx.engineOptions)
    const healthy = await engine.ping()
    return {
      exitCode: 0,
      data: { running: daemon !== null, pid: daemon?.pid ?? null, engineHealthy: healthy },
      humanText: daemon
        ? `Guardian daemon running (pid ${daemon.pid}), engine ${healthy ? 'healthy' : 'unreachable'}.`
        : `Guardian daemon is stopped. Engine ${healthy ? 'available' : 'unreachable'}.`,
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
      engineOptions: ctx.engineOptions,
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
      engineOptions: ctx.engineOptions,
      fetchImpl: ctx.fetchImpl,
      processStartedAt: ctx.processStartedAt,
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
