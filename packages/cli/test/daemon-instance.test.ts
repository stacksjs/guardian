import { afterEach, describe, expect, it } from 'bun:test'
import { type ChildProcess, spawn } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import {
  bootMsFromProcStat,
  claimDaemonInstance,
  DaemonRunningError,
  OWN_PROCESS_STARTED,
  processStartedAt,
  readDaemonInstance,
  runDaemonCommand,
} from '../src/index'

const children: ChildProcess[] = []
const dirs: string[] = []

afterEach(() => {
  for (const child of children.splice(0)) {
    try {
      child.kill('SIGKILL')
    }
    catch {}
  }
  for (const dir of dirs.splice(0))
    fs.rmSync(dir, { recursive: true, force: true })
})

function dataDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-daemon-instance-'))
  dirs.push(dir)
  return dir
}

/** A real process standing in for whatever now has a pid. */
async function sleeper(): Promise<ChildProcess> {
  const child = spawn('sleep', ['30'], { stdio: 'ignore' })
  children.push(child)
  await new Promise(resolve => child.once('spawn', resolve))
  return child
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  }
  catch {
    return false
  }
}

async function exited(child: ChildProcess): Promise<boolean> {
  if (child.exitCode !== null || child.signalCode !== null)
    return true
  return Promise.race([
    new Promise<boolean>(resolve => child.once('exit', () => resolve(true))),
    new Promise<boolean>(resolve => setTimeout(() => resolve(false), 5_000)),
  ])
}

describe('the daemon instance file', () => {
  it('reads when another process started from the system', async () => {
    const child = await sleeper()
    expect(Math.abs(processStartedAt(child.pid!)! - Date.now())).toBeLessThan(5_000)
    expect(processStartedAt(process.pid)).toBe(OWN_PROCESS_STARTED)
    child.kill('SIGKILL')
    await exited(child)
    expect(processStartedAt(child.pid!)).toBeNull()
  })

  it('never signals a process that has taken over a dead daemon\'s pid', async () => {
    const dir = dataDir()
    const stranger = await sleeper()
    // The daemon that wrote this started an hour before the process now holding its pid.
    fs.writeFileSync(path.join(dir, 'daemon.pid'), JSON.stringify({ pid: stranger.pid, started: Date.now() - 3_600_000, token: 'old' }))
    expect((await runDaemonCommand('status', { json: true }, { dataDir: dir })).data).toMatchObject({ running: false, pid: null })

    const stop = await runDaemonCommand('stop', { json: true }, { dataDir: dir })
    expect(stop.exitCode).toBe(0)
    expect(stop.data).toMatchObject({ stopped: false, removedStalePidFile: true })
    expect(alive(stranger.pid!)).toBe(true)
    expect(fs.existsSync(path.join(dir, 'daemon.pid'))).toBe(false)
  })

  it('never signals the pid in a bare pid file from an earlier version, which cannot be checked', async () => {
    const dir = dataDir()
    const stranger = await sleeper()
    fs.writeFileSync(path.join(dir, 'daemon.pid'), `${stranger.pid}\n`)
    expect(readDaemonInstance(path.join(dir, 'daemon.pid'))).toBeNull()
    expect((await runDaemonCommand('stop', { json: true }, { dataDir: dir })).data).toMatchObject({ stopped: false, removedStalePidFile: true })
    expect(alive(stranger.pid!)).toBe(true)
  })

  it('stops the recorded daemon and waits until it has exited', async () => {
    const dir = dataDir()
    const daemon = await sleeper()
    fs.writeFileSync(path.join(dir, 'daemon.pid'), JSON.stringify({ pid: daemon.pid, started: processStartedAt(daemon.pid!), token: 't' }))
    expect((await runDaemonCommand('status', { json: true }, { dataDir: dir })).data).toMatchObject({ running: true, pid: daemon.pid })

    const stop = await runDaemonCommand('stop', { json: true }, { dataDir: dir })
    expect(stop.data).toEqual({ stopped: true, pid: daemon.pid })
    expect(await exited(daemon)).toBe(true)
    expect(fs.existsSync(path.join(dir, 'daemon.pid'))).toBe(false)
  })

  it('reports a daemon it may not signal as running, and keeps its pid file', async () => {
    const dir = dataDir()
    const daemon = await sleeper()
    fs.writeFileSync(path.join(dir, 'daemon.pid'), JSON.stringify({ pid: daemon.pid, started: processStartedAt(daemon.pid!), token: 't' }))
    const notPermitted = () => {
      throw Object.assign(new Error('operation not permitted'), { code: 'EPERM' })
    }
    const stop = await runDaemonCommand('stop', { json: true }, { dataDir: dir, signalDaemon: notPermitted })
    expect(stop.exitCode).toBe(4)
    expect(stop.humanText).toContain('another user')
    expect(alive(daemon.pid!)).toBe(true)
    expect(readDaemonInstance(path.join(dir, 'daemon.pid'))?.pid).toBe(daemon.pid)
  })

  it('lets one daemon or tick run per data directory, and takes over a stale file', async () => {
    const dir = dataDir()
    const file = path.join(dir, 'daemon.pid')
    const release = claimDaemonInstance(file)
    expect(() => claimDaemonInstance(file)).toThrow(DaemonRunningError)
    const once = await runDaemonCommand('start', { once: true, json: true }, { dataDir: dir })
    expect(once.exitCode).toBe(4)
    expect(once.data).toMatchObject({ started: false, pid: process.pid })
    release()
    expect(fs.existsSync(file)).toBe(false)

    fs.writeFileSync(file, JSON.stringify({ pid: process.pid, started: OWN_PROCESS_STARTED - 3_600_000, token: 'earlier' }))
    const again = claimDaemonInstance(file)
    expect(readDaemonInstance(file)?.token).not.toBe('earlier')
    again()
  })

  it('takes a live pid to be the daemon when the system will not say when it started, but does not signal it', async () => {
    const dir = dataDir()
    const file = path.join(dir, 'daemon.pid')
    const child = await sleeper()
    fs.writeFileSync(file, JSON.stringify({ pid: child.pid, started: Date.now(), token: 't' }))
    const unknown = () => undefined
    expect(() => claimDaemonInstance(file, unknown)).toThrow(DaemonRunningError)
    let signalled = false
    const stop = await runDaemonCommand('stop', { json: true }, { dataDir: dir, processStartedAt: unknown, signalDaemon: () => {
      signalled = true
    } })
    expect(stop).toMatchObject({ exitCode: 4, data: { stopped: false, pid: child.pid } })
    expect(signalled).toBe(false)
    expect(readDaemonInstance(file)?.pid).toBe(child.pid)
  })

  it('reads the start time in /proc/<pid>/stat past a program name with spaces and brackets', () => {
    const fields = ['S', ...Array.from({ length: 18 }, (_, i) => String(i)), '123456', '0']
    expect(bootMsFromProcStat(`42 (a (b) c) ${fields.join(' ')}\n`)).toBe(1_234_560)
    expect(bootMsFromProcStat('')).toBeUndefined()
  })
})
