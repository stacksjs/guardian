/** What every command shares: its context, its result, and where a host keeps its files. */
import * as os from 'node:os'
import * as path from 'node:path'
import type { EngineClientOptions } from '@guardian/core'
import type { ProcessStartedAt } from '../daemon-instance'
import type { ServiceCommandRunner } from '../service'

export interface CliContext {
  dataDir?: string
  engineOptions?: EngineClientOptions
  fetchImpl?: typeof fetch
  stdout?: (line: string) => void
  stderr?: (line: string) => void
  /**
   * Shows one line of progress in place of the last, or clears it with null. Set only when
   * stderr is a terminal: piped or logged output gets no progress at all.
   */
  progress?: (line: string | null) => void
  /** The environment to read; defaults to `process.env`. */
  env?: Record<string, string | undefined>
  /** Reads standard input to its end; defaults to reading `process.stdin`. */
  readStdin?: () => Promise<string>
  /** How to ask when a process started, for telling the daemon from a process reusing its pid. */
  processStartedAt?: ProcessStartedAt
  /** How `daemon stop` signals the daemon; defaults to SIGTERM. */
  signalDaemon?: (pid: number) => void
  /** Where `daemon install` puts the service file by default; tests must set it. */
  defaultServiceDir?: string
  /** Runs launchctl and systemctl for `daemon install` and `uninstall`. */
  runServiceCommand?: ServiceCommandRunner
}

export interface CommandResult<T = unknown> {
  exitCode: 0 | 1 | 2 | 3 | 4
  data: T
  humanText: string
}

/**
 * The result of a command that could not do what was asked: `--json` prints `{ "error": ... }`
 * and text output says so on stderr, both with exit code 4.
 */
export function commandError<T extends object = Record<never, never>>(message: string, extra?: T): CommandResult<T & { error: string }> {
  return { exitCode: 4, data: { ...(extra ?? {} as T), error: message }, humanText: `Error: ${message}` }
}

/**
 * Whether a result reports a command that could not run, as opposed to one that ran and found
 * something: an error result names its error at the top of its data.
 */
export function isCommandError(result: CommandResult): boolean {
  const data = result.data as { error?: unknown } | null
  return result.exitCode === 4 && typeof data === 'object' && data !== null && typeof data.error === 'string'
}

/**
 * Write a result the way both CLIs print it, and return its exit code. `--json` puts the data on
 * stdout, an error included, so a script reads one document either way; text output puts an error
 * on stderr and anything else on stdout.
 */
export function writeCommandResult(result: CommandResult, json: boolean, ctx: Pick<CliContext, 'stdout' | 'stderr'>): CommandResult['exitCode'] {
  if (json)
    ctx.stdout?.(JSON.stringify(result.data, null, 2))
  else if (result.humanText)
    (isCommandError(result) ? ctx.stderr : ctx.stdout)?.(result.humanText)
  return result.exitCode
}

/** The context both CLIs run commands with: lines to this process's stdout and stderr. */
export function processCliContext(ctx: CliContext = {}): CliContext {
  return {
    stdout: line => process.stdout.write(`${line}\n`),
    stderr: line => process.stderr.write(`${line}\n`),
    // Carriage return and erase-line, so each update replaces the last on the same line.
    ...(process.stderr.isTTY ? { progress: (line: string | null) => process.stderr.write(line === null ? '\r\x1B[2K' : `\r\x1B[2K${line.slice(0, Math.max(20, (process.stderr.columns || 80) - 1))}`) } : {}),
    ...ctx,
  }
}

export function resolveDataDir(ctx: CliContext = {}): string {
  return path.resolve(ctx.dataDir ?? process.env.GUARDIAN_DATA_DIR ?? path.join(os.homedir(), '.guardian'))
}

export function resolvePaths(ctx: CliContext) {
  const dir = resolveDataDir(ctx)
  return {
    dir,
    enrolmentFile: path.join(dir, 'enrolment.json'),
    policyFile: path.join(dir, 'policy.json'),
    quarantineDir: path.join(dir, 'quarantine'),
    feedsDir: path.join(dir, 'feeds'),
    spoolDir: path.join(dir, 'spool'),
    pidFile: path.join(dir, 'daemon.pid'),
  }
}
