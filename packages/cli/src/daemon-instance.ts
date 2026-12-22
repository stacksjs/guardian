/**
 * The daemon's instance file: which process is the running daemon, so that only one runs per data
 * directory and `daemon stop` signals that process and no other.
 *
 * - The file records the daemon's pid, when that process started and a random token. A pid alone
 *   is not enough: once the daemon dies, the system can give its pid to any other process, and a
 *   stop that trusted the pid would signal that one.
 * - A process is the recorded daemon only while it is alive and the system says it started when
 *   the file says. A process owned by another user still counts as alive.
 * - When the system will not say, a live pid is taken to be the daemon, so that a second one never
 *   starts beside it, but it is not signalled.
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
  /** When the daemon's process started, in milliseconds on `clock`. */
  started: number
  /** What `started` counts from: the epoch when absent, else the system's boot. */
  clock?: 'boot'
  token: string
}

/** When process `pid` started, null when there is no such process, undefined when that is unknown. */
export type ProcessStartedAt = (pid: number) => number | null | undefined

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

/** Whether a process holds `pid`, whoever owns it. */
function pidExists(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  }
  catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM'
  }
}

/** Ask the system, through `ps`, when process `pid` started, in milliseconds since the epoch. */
export const processStartedAt: ProcessStartedAt = (pid) => {
  if (pid === process.pid)
    return OWN_PROCESS_STARTED
  if (!pidExists(pid))
    return null
  // A system without `ps`, or with one that does not know these options, cannot say.
  const run = spawnSync('ps', ['-o', 'etime=', '-p', String(pid)], { encoding: 'utf8', timeout: 5_000, killSignal: 'SIGKILL', env: { ...process.env, LC_ALL: 'C' } })
  const elapsed = run.status === 0 ? elapsedMs(run.stdout) : null
  return elapsed === null ? (pidExists(pid) ? undefined : null) : Date.now() - elapsed
}

/** Clock ticks per second in /proc: fixed at 100 for programs on every Linux Guardian runs on. */
const PROC_TICKS_PER_SECOND = 100

/** The start time in a `/proc/<pid>/stat` line, in milliseconds since boot, or undefined. */
export function bootMsFromProcStat(stat: string): number | undefined {
  // The second field is the program's name in brackets and may hold spaces and brackets itself,
  // so fields are counted from the last bracket: the start time is field 22, and field 3 is next.
  const ticks = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19])
  return Number.isFinite(ticks) ? ticks * (1000 / PROC_TICKS_PER_SECOND) : undefined
}

/**
 * When process `pid` started, in milliseconds since boot, from Linux's /proc. Unlike a time of
 * day it stays the same when the clock is set, as it is soon after boot on many machines, and it
 * needs no `ps`, which small images leave out.
 */
const processStartedSinceBoot: ProcessStartedAt = (pid) => {
  try {
    return bootMsFromProcStat(fs.readFileSync(`/proc/${pid}/stat`, 'utf8'))
  }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    return code === 'ENOENT' || code === 'ESRCH' ? null : undefined
  }
}

/** This process's start, on the clock this system records. */
function ownStart(): Pick<DaemonInstance, 'started' | 'clock'> {
  const sinceBoot = process.platform === 'linux' ? processStartedSinceBoot(process.pid) : undefined
  return typeof sinceBoot === 'number' ? { started: sinceBoot, clock: 'boot' } : { started: OWN_PROCESS_STARTED }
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

/**
 * Whether the recorded daemon is still that process: alive, and started when recorded. `unknown`
 * is a live pid the system will not say more about.
 */
function instanceState(instance: DaemonInstance, startedAt?: ProcessStartedAt): 'alive' | 'gone' | 'unknown' {
  const started = (startedAt ?? (instance.clock === 'boot' ? processStartedSinceBoot : processStartedAt))(instance.pid)
  if (started === undefined)
    return 'unknown'
  return started !== null && Math.abs(started - instance.started) <= START_TOLERANCE_MS ? 'alive' : 'gone'
}

/** Whether the recorded daemon is, or may be, still running. */
export function isInstanceAlive(instance: DaemonInstance, startedAt?: ProcessStartedAt): boolean {
  return instanceState(instance, startedAt) !== 'gone'
}

/** The daemon running for this instance file, or null when none is. */
export function runningDaemon(file: string, startedAt?: ProcessStartedAt): DaemonInstance | null {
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
export function claimDaemonInstance(file: string, startedAt?: ProcessStartedAt): () => void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  const instance: DaemonInstance = { pid: process.pid, ...ownStart(), token: randomBytes(16).toString('hex') }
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
  | { state: 'unverified', pid: number }
  | { state: 'still-running', pid: number }

/**
 * Stop the recorded daemon: SIGTERM to that process only, then wait for it to exit. A file that
 * names no live daemon is removed and nothing is signalled.
 */
export async function stopDaemonInstance(
  file: string,
  options: { startedAt?: ProcessStartedAt, timeoutMs?: number, signal?: (pid: number) => void } = {},
): Promise<StopOutcome> {
  const { startedAt } = options
  const instance = readDaemonInstance(file)
  if (instance === undefined)
    return { state: 'not-running', removedStale: false }
  if (!instance || !isInstanceAlive(instance, startedAt)) {
    removeQuietly(file)
    return { state: 'not-running', removedStale: true }
  }
  if (instanceState(instance, startedAt) === 'unknown')
    return { state: 'unverified', pid: instance.pid }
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
