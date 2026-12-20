/**
 * The daemon's instance file: which process is the running daemon, so that only one runs per data
 * directory and `daemon stop` signals that process and no other.
 *
 * - The file records the daemon's pid, when that process started and a random token. A pid alone
 *   is not enough: once the daemon dies, the system can give its pid to any other process, and a
 *   stop that trusted the pid would signal that one.
 * - A process is the recorded daemon only while it is alive and the system says it started when
 *   the file says. A process owned by another user still counts as alive.
 * - The file is written whole to a temporary name and hard-linked into place, so it never exists
 *   half written, and two daemons starting at once cannot both take it.
 */
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

export interface DaemonInstance {
  pid: number
  /** When the daemon's process started, in milliseconds since the epoch. */
  started: number
  token: string
}

/** When process `pid` started, in milliseconds since the epoch, or null when there is none. */
export type ProcessStartedAt = (pid: number) => number | null

/** The system's start time and this one's agree to within this: `ps` counts whole seconds. */
const START_TOLERANCE_MS = 3_000

/** When this process started, as the system would report it to another process. */
export const OWN_PROCESS_STARTED = Math.round(performance.timeOrigin)

export class DaemonRunningError extends Error {
  constructor(readonly pid: number) {
    super(`a Guardian daemon is already running for this data directory (pid ${pid})`)
    this.name = 'DaemonRunningError'
  }
}

/** `ps` elapsed time, `[[dd-]hh:]mm:ss`, in milliseconds. */
function elapsedMs(text: string): number | null {
  const match = /^(?:(?:(\d+)-)?(\d+):)?(\d+):(\d+)$/.exec(text.trim())
  if (!match)
    return null
  const [, days, hours, minutes, seconds] = match
  return (((Number(days ?? 0) * 24 + Number(hours ?? 0)) * 60 + Number(minutes)) * 60 + Number(seconds)) * 1000
}

/** Ask the system, through `ps`, when process `pid` started: on macOS and Linux alike. */
export const processStartedAt: ProcessStartedAt = (pid) => {
  if (pid === process.pid)
    return OWN_PROCESS_STARTED
  const run = spawnSync('ps', ['-o', 'etime=', '-p', String(pid)], { encoding: 'utf8', timeout: 5_000, env: { ...process.env, LC_ALL: 'C' } })
  if (run.status !== 0)
    return null
  const elapsed = elapsedMs(run.stdout)
  return elapsed === null ? null : Date.now() - elapsed
}

/**
 * The instance the file records, null when it does not parse as one (including a bare pid
 * written by an earlier version, which cannot be checked), undefined when there is no file.
 */
export function readDaemonInstance(file: string): DaemonInstance | null | undefined {
  let text: string
  try {
    text = fs.readFileSync(file, 'utf8')
  }
  catch {
    return undefined
  }
  try {
    const parsed = JSON.parse(text) as Partial<DaemonInstance> | null
    if (parsed && typeof parsed === 'object' && Number.isSafeInteger(parsed.pid) && (parsed.pid as number) > 0
      && Number.isFinite(parsed.started) && typeof parsed.token === 'string')
      return parsed as DaemonInstance
  }
  catch {}
  return null
}

/** Whether the recorded daemon is still that process: alive, and started when recorded. */
export function isInstanceAlive(instance: DaemonInstance, startedAt: ProcessStartedAt = processStartedAt): boolean {
  const started = startedAt(instance.pid)
  return started !== null && Math.abs(started - instance.started) <= START_TOLERANCE_MS
}

/** The daemon running for this instance file, or null when none is. */
export function runningDaemon(file: string, startedAt: ProcessStartedAt = processStartedAt): DaemonInstance | null {
  const instance = readDaemonInstance(file)
  return instance && isInstanceAlive(instance, startedAt) ? instance : null
}

function removeQuietly(file: string): void {
  try {
    fs.unlinkSync(file)
  }
  catch {}
}

/**
 * Record this process as the daemon, or throw `DaemonRunningError` when another live daemon holds
 * the file. A file naming a dead process, a process that has since reused its pid, or nothing
 * readable is replaced. Returns the release function, which removes the file only while it is
 * still this process's.
 */
export function claimDaemonInstance(file: string, startedAt: ProcessStartedAt = processStartedAt): () => void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  const instance: DaemonInstance = { pid: process.pid, started: OWN_PROCESS_STARTED, token: randomBytes(16).toString('hex') }
  for (let attempt = 0; attempt < 3; attempt++) {
    const temp = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
    fs.writeFileSync(temp, `${JSON.stringify(instance)}\n`, { mode: 0o600, flag: 'wx' })
    try {
      fs.linkSync(temp, file)
      return () => {
        if (readDaemonInstance(file)?.token === instance.token)
          removeQuietly(file)
      }
    }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST')
        throw error
    }
    finally {
      removeQuietly(temp)
    }
    const holder = readDaemonInstance(file)
    if (holder === undefined)
      continue
    if (holder && isInstanceAlive(holder, startedAt))
      throw new DaemonRunningError(holder.pid)
    // Stale: move it aside and check it is still the one judged stale before dropping it, so a
    // daemon that took the file in the meantime keeps it.
    const aside = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.stale`
    try {
      fs.renameSync(file, aside)
    }
    catch {
      continue
    }
    const moved = readDaemonInstance(aside)
    if (moved === null ? holder === null : moved?.token === holder?.token) {
      removeQuietly(aside)
      continue
    }
    try {
      fs.linkSync(aside, file)
    }
    catch {}
    removeQuietly(aside)
  }
  const holder = readDaemonInstance(file)
  throw new DaemonRunningError(holder ? holder.pid : 0)
}

export type StopOutcome =
  | { state: 'not-running', removedStale: boolean }
  | { state: 'stopped', pid: number }
  | { state: 'not-permitted', pid: number }
  | { state: 'still-running', pid: number }

/**
 * Stop the recorded daemon: SIGTERM to that process only, then wait for it to exit. A file that
 * names no live daemon is removed and nothing is signalled.
 */
export async function stopDaemonInstance(
  file: string,
  options: { startedAt?: ProcessStartedAt, timeoutMs?: number, signal?: (pid: number) => void } = {},
): Promise<StopOutcome> {
  const startedAt = options.startedAt ?? processStartedAt
  const instance = readDaemonInstance(file)
  if (instance === undefined)
    return { state: 'not-running', removedStale: false }
  if (!instance || !isInstanceAlive(instance, startedAt)) {
    removeQuietly(file)
    return { state: 'not-running', removedStale: true }
  }
  try {
    ;(options.signal ?? (pid => process.kill(pid, 'SIGTERM')))(instance.pid)
  }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EPERM')
      return { state: 'not-permitted', pid: instance.pid }
    if ((error as NodeJS.ErrnoException).code !== 'ESRCH')
      throw error
  }
  const deadline = Date.now() + (options.timeoutMs ?? 15_000)
  while (isInstanceAlive(instance, startedAt)) {
    if (Date.now() >= deadline)
      return { state: 'still-running', pid: instance.pid }
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  // The daemon removes its own file as it stops; one killed outright leaves it behind.
  if (readDaemonInstance(file)?.token === instance.token)
    removeQuietly(file)
  return { state: 'stopped', pid: instance.pid }
}
