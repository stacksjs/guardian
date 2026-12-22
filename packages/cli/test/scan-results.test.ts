import { afterEach, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { EICAR_TEST_STRING, type EngineClientOptions, QuarantineStore, type ScanOutcome } from '@guardian/core'
import { runDaemonCommand, runEnrolCommand, runScanCommand, runStatusCommand, writeCommandResult } from '../src/commands'

const dirs: string[] = []
function tmp(): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-scan-results-')))
  dirs.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of dirs.splice(0))
    fs.rmSync(dir, { recursive: true, force: true })
})

/** An in-process engine that answers every scan with `outcome`. */
function engineAnswering(outcome: ScanOutcome): EngineClientOptions {
  return {
    dbPath: '/fake.zavdb',
    ffiLoader: async () => ({
      version: () => 'test',
      open: () => ({ scanBuffer: () => ({ outcome, clean: outcome === 'clean', signature: null, source: 'clamav', severity: 'info', sha256: '', bytes: 5 }) }),
    }),
  }
}

describe('what a scan says it found', () => {
  it('never calls a file it could not scan to the end infected or clean', async () => {
    const dir = tmp()
    const file = path.join(dir, 'a.bin')
    fs.writeFileSync(file, 'hello')
    for (const [outcome, counts] of [['limited', { limited: 1, errors: 0 }], ['error', { limited: 0, errors: 1 }]] as const) {
      const ctx = { dataDir: path.join(dir, 'data'), engineOptions: engineAnswering(outcome) }
      for (const target of ['-', file]) {
        const res = await runScanCommand([target], { stdinBytes: new TextEncoder().encode('hello') }, ctx)
        expect(res.exitCode).toBe(4)
        expect(res.data).toMatchObject({ files: 0, infected: 0, detections: [], ...counts })
        expect(res.humanText).toContain('Result:     Incomplete')
      }
    }
    const clean = await runScanCommand([file], {}, { dataDir: path.join(dir, 'data'), engineOptions: engineAnswering('clean') })
    expect(clean).toMatchObject({ exitCode: 0, humanText: expect.stringContaining('Result:     Clean') })
  })

  it('does not call a file clean, or the engine healthy, with only the EICAR signature loaded', async () => {
    const dir = tmp()
    const file = path.join(dir, 'a.bin')
    fs.writeFileSync(file, 'hello')
    const ctx = { dataDir: path.join(dir, 'data'), engineOptions: { dbPath: undefined } }
    const scan = await runScanCommand([file], {}, ctx)
    expect(scan.humanText).toContain('not scanned for real malware')
    expect(scan.humanText).not.toContain('Clean')
    expect((await runStatusCommand({}, ctx)).humanText).not.toContain('healthy')
    const daemon = await runDaemonCommand('status', {}, ctx)
    expect(daemon.data).toMatchObject({ coverage: 'baseline', degradedReason: expect.stringContaining('no signature database') })
    expect(daemon.humanText).toContain('EICAR test signature only')
  })

  it('quarantines the file behind a symlinked target, and keeps the report when one cannot be moved', async () => {
    const dir = tmp()
    const dataDir = path.join(dir, 'data')
    const real = path.join(dir, 'eicar.com')
    const link = path.join(dir, 'link.com')
    fs.writeFileSync(real, EICAR_TEST_STRING)
    fs.symlinkSync(real, link)
    const res = await runScanCommand([link], { quarantine: true }, { dataDir })
    expect(res.exitCode).toBe(2)
    expect(res.data.detections[0]).toMatchObject({ path: link, action: 'quarantined', quarantine: { originalPath: real } })
    expect(fs.existsSync(real)).toBe(false)

    const file = path.join(dir, 'again.com')
    fs.writeFileSync(file, EICAR_TEST_STRING)
    const quarantineFile = QuarantineStore.prototype.quarantineFile
    QuarantineStore.prototype.quarantineFile = () => {
      throw new Error('disk full')
    }
    try {
      const errors: string[] = []
      const failed = await runScanCommand([file], { quarantine: true }, { dataDir, stderr: line => errors.push(line) })
      expect(failed.exitCode).toBe(2)
      expect(failed.data).toMatchObject({ infected: 1, detections: [{ action: 'reported' }], notQuarantined: [{ path: file, error: 'disk full' }] })
      expect(errors.join('\n')).toContain('was not quarantined: disk full')
    }
    finally {
      QuarantineStore.prototype.quarantineFile = quarantineFile
    }
  })
})

describe('installing the daemon service', () => {
  it('writes the engine to use into the service, and warns when there is none', async () => {
    const dir = tmp()
    const install = async (options: { db?: string, socket?: string, allowUnsigned?: boolean }, env: Record<string, string> = {}) => {
      const warnings: string[] = []
      const res = await runDaemonCommand('install', { serviceDir: dir, platform: 'linux', ...options }, { dataDir: path.join(dir, 'data'), env, stderr: line => warnings.push(line) })
      return { content: (res.data as { content: string }).content, warnings }
    }
    expect((await install({ db: '/srv/sig.zavdb' })).content).toContain('"--foreground" "--db" "/srv/sig.zavdb"')
    expect((await install({}, { GUARDIAN_ZAV_DB: '/env/sig.zavdb' })).content).toContain('"--db" "/env/sig.zavdb"')
    expect((await install({ socket: '/run/zavd.sock' }, { GUARDIAN_ZAV_DB: '/env/sig.zavdb' })).content).toContain('"--foreground" "--socket" "/run/zavd.sock"')
    // Trust in an unsigned database goes with the database, and is never written without one.
    expect((await install({ db: '/srv/sig.zavdb', allowUnsigned: true })).content).toContain('"--db" "/srv/sig.zavdb" "--allow-unsigned"')
    expect((await install({}, { GUARDIAN_ZAV_DB: '/env/sig.zavdb', ZAV_ALLOW_UNSIGNED: '1' })).content).toContain('"--db" "/env/sig.zavdb" "--allow-unsigned"')
    expect((await install({ db: '/srv/sig.zavdb' })).content).not.toContain('--allow-unsigned')
    expect((await install({ socket: '/run/zavd.sock', allowUnsigned: true })).content).not.toContain('--allow-unsigned')
    const none = await install({})
    expect(none.warnings.join()).toContain('no signature database')
    expect(none.content).not.toContain('--db')
  })

  it('names the error of a failed start at the top of its result, so it goes to stderr', async () => {
    const dir = tmp()
    const res = await runDaemonCommand('install', { platform: 'darwin' }, {
      dataDir: path.join(dir, 'data'),
      defaultServiceDir: path.join(dir, 'LaunchAgents'),
      env: {},
      runServiceCommand: argv => ({ status: argv[1] === 'print' ? 1 : 5, output: 'Input/output error' }),
    })
    const out: string[] = []
    const err: string[] = []
    expect(writeCommandResult(res, false, { stdout: line => out.push(line), stderr: line => err.push(line) })).toBe(4)
    expect(out).toEqual([])
    expect(err.join()).toContain('could not be started')
  })
})

describe('the data directory', () => {
  it('is closed to other users when it is Guardian\'s, and left alone when it is not', async () => {
    const ours = tmp()
    fs.mkdirSync(path.join(ours, 'quarantine'))
    const other = tmp()
    for (const dir of [ours, other]) {
      fs.chmodSync(dir, 0o755)
      await runDaemonCommand('status', {}, { dataDir: dir })
    }
    expect(fs.statSync(ours).mode & 0o777).toBe(0o700)
    expect(fs.statSync(other).mode & 0o777).toBe(0o755)
  })
})

describe('an enrolment token given as an argument', () => {
  it('is warned about, and not repeated', async () => {
    const warnings: string[] = []
    const fetchImpl = (async () => new Response('{"error":"no"}', { status: 401 })) as unknown as typeof fetch
    await runEnrolCommand('https://guardian.example', 'the-token-value', {}, { dataDir: tmp(), fetchImpl, stderr: line => warnings.push(line) })
    expect(warnings.join()).toContain('--token-stdin')
    expect(warnings.join()).not.toContain('the-token-value')
  })
})
