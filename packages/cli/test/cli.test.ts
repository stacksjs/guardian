import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import * as zlib from 'node:zlib'
import { defaultPolicy, EICAR_SIGNATURE, EICAR_TEST_STRING, GUARDIAN_VERSION, QuarantineStore, saveEnrolmentConfig, savePolicyToFile } from '@guardian/core'
import { type CLI, cli } from '@stacksjs/clapp'
import { writeFakeZav, zavHostReport } from '../../core/test/support/fake-zav'
import { validateScanReportForIngest } from '../../core/test/support/scan-report'
import {
  activateDaemonService,
  commandError,
  createCLI,
  deactivateDaemonService,
  guardianCliCommand,
  GuardianDaemonAgent,
  installDaemonService,
  normalizeIntervalMs,
  parseDurationMs,
  registerGuardianCommands,
  runAuditCommand,
  runDaemonCommand,
  runDoctorCommand,
  runEnrolCommand,
  runHostCommand,
  runQuarantineCommand,
  runScanCommand,
  runStatusCommand,
  runWatchCommand,
  uninstallDaemonService,
  writeCommandResult,
} from '../src/index'

function makeZip(filename: string, content: Uint8Array): Uint8Array {
  const nameBuf = Buffer.from(filename, 'utf8')
  const rawBuf = Buffer.from(content)
  const dataBuf = zlib.deflateRawSync(rawBuf)
  const local = Buffer.alloc(30 + nameBuf.length)
  local.writeUInt32LE(0x04034B50, 0)
  local.writeUInt16LE(20, 4)
  local.writeUInt16LE(8, 8)
  local.writeUInt32LE(dataBuf.length, 18)
  local.writeUInt32LE(rawBuf.length, 22)
  local.writeUInt16LE(nameBuf.length, 26)
  nameBuf.copy(local, 30)
  const central = Buffer.alloc(46 + nameBuf.length)
  central.writeUInt32LE(0x02014B50, 0)
  central.writeUInt16LE(20, 4)
  central.writeUInt16LE(20, 6)
  central.writeUInt16LE(8, 10)
  central.writeUInt32LE(dataBuf.length, 20)
  central.writeUInt32LE(rawBuf.length, 24)
  central.writeUInt16LE(nameBuf.length, 28)
  nameBuf.copy(central, 46)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054B50, 0)
  eocd.writeUInt16LE(1, 8)
  eocd.writeUInt16LE(1, 10)
  eocd.writeUInt32LE(central.length, 12)
  eocd.writeUInt32LE(local.length + dataBuf.length, 16)
  const out = Buffer.concat([local, dataBuf, central, eocd])
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

/**
 * `guardian watch` over `dir`, once it is known to see changes there. The system attaches a watcher
 * at its own pace, so a clean file is written again until the command says it scanned one: only then
 * is a file dropped once sure to be seen.
 */
async function watchLive(dir: string, options: Parameters<typeof runWatchCommand>[1], ctx: Parameters<typeof runWatchCommand>[2]) {
  const scans: string[] = []
  const controller = new AbortController()
  const result = runWatchCommand([dir], { ...options, json: true, debounceMs: 50, signal: controller.signal }, {
    ...ctx,
    stdout: line => scans.push((JSON.parse(line) as { path: string }).path),
  })
  const scanned = async (file: string, whileWaiting?: () => void): Promise<void> => {
    const deadline = Date.now() + 15_000
    while (!scans.includes(file)) {
      if (Date.now() > deadline) {
        controller.abort()
        await result
        throw new Error(`${file} was not scanned within 15 seconds`)
      }
      whileWaiting?.()
      await Bun.sleep(100)
    }
  }
  const probe = path.join(dir, 'probe.txt')
  await scanned(probe, () => fs.writeFileSync(probe, `${Date.now()}\n`))
  return {
    scanned,
    stop: () => {
      controller.abort()
      return result
    },
  }
}

describe('@guardian/cli commands', () => {
  let tmpDir: string
  let dataDir: string
  let cleanDir: string
  let infectedDir: string

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-cli-test-'))
    dataDir = path.join(tmpDir, 'data')
    cleanDir = path.join(tmpDir, 'clean')
    infectedDir = path.join(tmpDir, 'infected')
    fs.mkdirSync(cleanDir, { recursive: true })
    fs.mkdirSync(infectedDir, { recursive: true })

    fs.writeFileSync(path.join(cleanDir, 'notes.txt'), 'safe document\n')
    fs.writeFileSync(path.join(infectedDir, 'eicar.com'), EICAR_TEST_STRING, 'ascii')
    fs.writeFileSync(path.join(infectedDir, 'bundle.zip'), makeZip('sample/eicar.com', Buffer.from(EICAR_TEST_STRING, 'ascii')))
  })

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  })

  it('scans clean fixtures with exit code 0 and valid P10.02 JSON', async () => {
    const res = await runScanCommand([cleanDir], { json: true }, { dataDir })
    expect(res.exitCode).toBe(0)
    expect(res.data.files).toBe(1)
    expect(res.data.infected).toBe(0)
    expect(validateScanReportForIngest(res.data)).toEqual([])
  })

  it('scans plain and zipped EICAR with exit code 2 and valid P10.02 JSON', async () => {
    const res = await runScanCommand([infectedDir], { json: true }, { dataDir })
    expect(res.exitCode).toBe(2)
    expect(res.data.files).toBe(2)
    expect(res.data.infected).toBe(2)
    expect(res.data.detections.map(d => d.signature)).toEqual([EICAR_SIGNATURE, EICAR_SIGNATURE])
    expect(validateScanReportForIngest(res.data)).toEqual([])
  })

  it.skipIf(process.getuid?.() === 0)('does not call a scan clean when a file could not be read', async () => {
    const dir = path.join(tmpDir, 'partly-unreadable')
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(path.join(dir, 'readable.txt'), 'fine\n')
    const locked = path.join(dir, 'locked.txt')
    fs.writeFileSync(locked, 'unreadable\n')
    fs.chmodSync(locked, 0o000)
    try {
      const partial = await runScanCommand([dir], { json: true }, { dataDir })
      expect(partial.data).toMatchObject({ files: 1, errors: 1, infected: 0 })
      expect(partial.exitCode).toBe(4)

      // A detection says more than the error, so its severity stays the exit code.
      fs.writeFileSync(path.join(dir, 'eicar.com'), EICAR_TEST_STRING, 'ascii')
      const found = await runScanCommand([dir], { json: true }, { dataDir })
      expect(found.data).toMatchObject({ errors: 1, infected: 1 })
      expect(found.exitCode).toBe(2)
    }
    finally {
      fs.chmodSync(locked, 0o600)
    }
  })

  it('refuses --report on a host that is not enrolled before scanning or quarantining anything', async () => {
    const sample = path.join(tmpDir, 'unenrolled', 'dropper.bin')
    fs.mkdirSync(path.dirname(sample), { recursive: true })
    fs.writeFileSync(sample, EICAR_TEST_STRING, 'ascii')
    const unenrolled = path.join(tmpDir, 'unenrolled-data')
    let scanned = false
    const res = await runScanCommand([sample], { report: true, quarantine: true }, {
      dataDir: unenrolled,
      stderr: () => { scanned = true },
    })
    expect(res.exitCode).toBe(4)
    expect((res.data as unknown as { error: string }).error).toContain('--report requires an enrolled host')
    expect(scanned).toBe(false)
    expect(fs.readFileSync(sample, 'ascii')).toBe(EICAR_TEST_STRING)
    expect(new QuarantineStore(path.join(unenrolled, 'quarantine')).list('held')).toEqual([])

    for (const other of [await runHostCommand({ report: true }, { dataDir: unenrolled }), await runAuditCommand({ report: true }, { dataDir: unenrolled })])
      expect(other).toMatchObject({ exitCode: 4, data: { error: expect.stringContaining('--report requires an enrolled host') } })
  })

  it('quarantines on scan and supports quarantine ls, restore with override, and permanent rm', async () => {
    const qDir = path.join(tmpDir, 'q-work')
    fs.mkdirSync(qDir, { recursive: true })
    const sample = path.join(qDir, 'dropper.bin')
    fs.writeFileSync(sample, EICAR_TEST_STRING, 'ascii')

    const scanRes = await runScanCommand([sample], { json: true, quarantine: true }, { dataDir })
    expect(scanRes.exitCode).toBe(2)
    expect(fs.existsSync(sample)).toBe(false)

    const lsRes = await runQuarantineCommand('ls', undefined, { json: true }, { dataDir })
    expect(lsRes.exitCode).toBe(0)
    const records = (lsRes.data as { records: Array<{ id: string, state: string }> }).records
    expect(records.length).toBeGreaterThanOrEqual(1)
    const id = records[0]!.id

    // Requires --yes confirmation
    const noConfirm = await runQuarantineCommand('restore', id, { json: true }, { dataDir })
    expect(noConfirm.exitCode).toBe(4)

    // Requires --override because signature still matches EICAR
    const noOverride = await runQuarantineCommand('restore', id, { json: true, yes: true }, { dataDir })
    expect(noOverride.exitCode).toBe(4)

    // Succeeds with --yes and --override
    const restored = await runQuarantineCommand('restore', id, { json: true, yes: true, override: true, reason: 'Test' }, { dataDir })
    expect(restored.exitCode).toBe(0)
    expect(fs.existsSync(sample)).toBe(true)

    // Re-quarantine and permanently delete
    await runScanCommand([sample], { json: true, quarantine: true }, { dataDir })
    const ls2 = await runQuarantineCommand('ls', undefined, { json: true }, { dataDir })
    const held = (ls2.data as { records: Array<{ id: string, state: string }> }).records.find(r => r.state === 'held')!
    const rmNoConfirm = await runQuarantineCommand('rm', held.id, { json: true }, { dataDir })
    expect(rmNoConfirm.exitCode).toBe(4)
    const rmRes = await runQuarantineCommand('rm', held.id, { json: true, yes: true, reason: 'Confirmed' }, { dataDir })
    expect(rmRes.exitCode).toBe(0)
  })

  it('watches a folder and detects a newly dropped EICAR file live', async () => {
    const watchDir = path.join(tmpDir, 'watched')
    fs.mkdirSync(watchDir, { recursive: true })
    const watching = await watchLive(watchDir, { quarantine: true }, { dataDir })
    const dropped = path.join(watchDir, 'live-eicar.com')
    fs.writeFileSync(dropped, EICAR_TEST_STRING, 'ascii')
    await watching.scanned(dropped)
    const res = await watching.stop()
    expect(res.exitCode).toBe(2)
    expect(res.data.detections.length).toBeGreaterThanOrEqual(1)
    expect(res.data.detections[0]?.signature).toBe(EICAR_SIGNATURE)
    expect(fs.existsSync(dropped)).toBe(false)
  })

  it('runs host checks, CVE audit, status, and enrol + report cleanly', async () => {
    const zavBinary = writeFakeZav(tmpDir, 'zav-clean', JSON.stringify(zavHostReport()), 0)
    const hostRes = await runHostCommand({ json: true }, { dataDir, engineOptions: { zavBinary } })
    expect(hostRes.exitCode).toBe(0)
    const auditRes = await runAuditCommand({ json: true }, { dataDir, engineOptions: { zavBinary } })
    expect(auditRes.exitCode).toBe(0)
    const statusRes = await runStatusCommand({ json: true }, { dataDir })
    expect(statusRes.exitCode).toBe(0)

    let reportedScans = 0
    const fakeFetch = (async (input: string | URL | Request) => {
      const url = String(input)
      if (url.endsWith('/api/hosts/enrol')) {
        return new Response(JSON.stringify({
          hostId: 42,
          nodeId: 'node-cli-1',
          credential: 'gdh_cli_secret',
          feedKey: null,
        }), { status: 201, headers: { 'Content-Type': 'application/json' } })
      }
      if (url.endsWith('/api/ingest/scans')) {
        reportedScans++
        return new Response(JSON.stringify({ created: 1, replayed: 0 }), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } })
    }) as typeof fetch

    const enrolRes = await runEnrolCommand('https://guardian.example', 'gde_tok', { json: true, name: 'cli-test-host' }, { dataDir, fetchImpl: fakeFetch })
    expect(enrolRes.exitCode).toBe(0)

    const reportRes = await runScanCommand([infectedDir], { json: true, report: true }, { dataDir, fetchImpl: fakeFetch })
    expect(reportRes.exitCode).toBe(2)
    expect(reportedScans).toBe(1)
    expect(reportRes.data.reported?.created).toBe(1)
  })

  it('installs and uninstalls launchd and systemd daemon services idempotently', async () => {
    const serviceDir = path.join(tmpDir, 'services')

    const mac1 = installDaemonService({ platform: 'darwin', serviceDir, dataDir, binaryPath: '/usr/local/bin/guardian' })
    expect(mac1.changed).toBe(true)
    expect(mac1.content).toContain('<string>com.stacksjs.guardian.daemon</string>')
    const mac2 = installDaemonService({ platform: 'darwin', serviceDir, dataDir, binaryPath: '/usr/local/bin/guardian' })
    expect(mac2.changed).toBe(false)

    // The service runs the daemon loop itself, not the start command that only checks in.
    expect(mac1.content).toContain('<string>/usr/local/bin/guardian</string>\n    <string>daemon</string>\n    <string>start</string>\n    <string>--foreground</string>')

    const lin1 = installDaemonService({ platform: 'linux', serviceDir, dataDir, binaryPath: '/usr/local/bin/guardian' })
    expect(lin1.changed).toBe(true)
    // Room for the runtime and a scan at the policy's file size limit; 128M killed it at rest.
    expect(lin1.content).toContain('MemoryHigh=768M\nMemoryMax=1G')
    expect(lin1.content).toContain('ExecStart="/usr/local/bin/guardian" "daemon" "start" "--foreground"')
    const lin2 = installDaemonService({ platform: 'linux', serviceDir, dataDir, binaryPath: '/usr/local/bin/guardian' })
    expect(lin2.changed).toBe(false)

    const rm1 = uninstallDaemonService({ platform: 'darwin', serviceDir })
    expect(rm1.removed).toBe(true)
    const rm2 = uninstallDaemonService({ platform: 'darwin', serviceDir })
    expect(rm2.removed).toBe(false)

    const status = await runDaemonCommand('status', { json: true }, { dataDir })
    expect(status.exitCode).toBe(0)
  })

  it('scans stdin streams cleanly via `guardian scan -` for clean and EICAR bytes (#61)', async () => {
    const cleanStdin = await runScanCommand(
      ['-'],
      { json: true, stdinBytes: new TextEncoder().encode('hello safe payload') },
      { dataDir },
    )
    expect(cleanStdin.exitCode).toBe(0)
    expect(cleanStdin.data.target).toBe('<stdin>')
    expect(cleanStdin.data.infected).toBe(0)

    const infectedStdin = await runScanCommand(
      ['-'],
      { json: true, stdinBytes: new TextEncoder().encode(EICAR_TEST_STRING) },
      { dataDir },
    )
    expect(infectedStdin.exitCode).toBe(2)
    expect(infectedStdin.data.infected).toBe(1)
    expect(infectedStdin.data.detections[0]?.signature).toBe('Eicar-Test-Signature')

    const sarifStdin = await runScanCommand(
      ['-'],
      { format: 'sarif', stdinBytes: new TextEncoder().encode(EICAR_TEST_STRING) },
      { dataDir },
    )
    expect(sarifStdin.exitCode).toBe(2)
    expect(sarifStdin.data.version).toBe('2.1.0')
    expect(sarifStdin.data.runs[0]?.results.length).toBe(1)
  })

  it('runs `guardian doctor` diagnostics and flags corrupted quarantine blobs (#61)', async () => {
    const docDir = path.join(tmpDir, 'doctor-data')
    const sample = path.join(tmpDir, 'doc-eicar.com')
    fs.writeFileSync(sample, EICAR_TEST_STRING)

    // Quarantine a file and verify doctor reports healthy quarantine
    const qScan = await runScanCommand([sample], { quarantine: true }, { dataDir: docDir })
    expect(qScan.exitCode).toBe(2)

    const docOk = await runDoctorCommand({ json: true }, { dataDir: docDir })
    // No signature database is configured, so the engine detects only the EICAR test file.
    const engineCheck = docOk.data.checks.find(c => c.name === 'engine')
    expect(engineCheck?.status).toBe('warn')
    expect(engineCheck?.detail).toContain('EICAR test signature only')
    expect(docOk.data.checks.find(c => c.name === 'quarantine')?.status).toBe('pass')

    // Corrupt the quarantined blob on disk and verify doctor fails quarantine check (exit code 4)
    const blobsDir = path.join(docDir, 'quarantine', 'blobs')
    const blobFiles = fs.readdirSync(blobsDir)
    expect(blobFiles.length).toBe(1)
    fs.writeFileSync(path.join(blobsDir, blobFiles[0]!), 'corrupted-bytes')

    const docFail = await runDoctorCommand({ json: true }, { dataDir: docDir })
    expect(docFail.exitCode).toBe(4)
    expect(docFail.data.overall).toBe('fail')
    expect(docFail.data.checks.find(c => c.name === 'quarantine')?.status).toBe('fail')
  })

  it('applies the host policy until the first sync and reports either file when it is invalid', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-host-policy-'))
    try {
      fs.writeFileSync(path.join(dir, 'policy.local.json'), JSON.stringify({ name: 'host-local', exclusions: ['**/skip/**'] }))
      const ok = await runDoctorCommand({ json: true }, { dataDir: dir })
      expect(ok.data.checks.find(c => c.name === 'policy')?.detail).toContain('"host-local", from policy.local.json')

      fs.mkdirSync(path.join(dir, 'skip'))
      fs.writeFileSync(path.join(dir, 'skip', 'eicar.com'), EICAR_TEST_STRING)
      expect((await runScanCommand([dir], {}, { dataDir: dir })).exitCode).toBe(0)

      fs.writeFileSync(path.join(dir, 'policy.local.json'), '{ not json')
      const bad = await runDoctorCommand({ json: true }, { dataDir: dir })
      const policyCheck = bad.data.checks.find(c => c.name === 'policy')
      expect(policyCheck?.status).toBe('fail')
      expect(policyCheck?.detail).toContain('policy.local.json')
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('enrolling a host', () => {
  /** Runs enrol against a fake server and says which token it received, if any reached it. */
  async function enrol(server: string, token: string | undefined, options: Parameters<typeof runEnrolCommand>[2], ctx: { env?: Record<string, string>, stdin?: string } = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-cli-enrol-'))
    let sent: string | null = null
    const fetchImpl = (async (_input: string | URL | Request, init?: RequestInit) => {
      sent = (JSON.parse(String(init?.body)) as { token: string }).token
      return new Response(JSON.stringify({ hostId: 7, nodeId: 'n-7', credential: 'gdh_enrolled', feedKey: null }), { status: 201, headers: { 'Content-Type': 'application/json' } })
    }) as unknown as typeof fetch
    try {
      const res = await runEnrolCommand(server, token, { json: true, name: 'enrol-host', ...options }, {
        dataDir: dir,
        fetchImpl,
        env: ctx.env ?? {},
        readStdin: async () => ctx.stdin ?? '',
      })
      return { res, sent: sent as string | null, saved: fs.existsSync(path.join(dir, 'enrolment.json')) }
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }

  it('takes the token from standard input or the environment, so it need not be on the command line', async () => {
    expect((await enrol('https://guardian.example', undefined, { tokenStdin: true }, { stdin: 'gde_from_stdin\nignored\n' })).sent).toBe('gde_from_stdin')
    expect((await enrol('https://guardian.example', undefined, {}, { env: { GUARDIAN_ENROLMENT_TOKEN: ' gde_from_env ' } })).sent).toBe('gde_from_env')
    expect((await enrol('https://guardian.example', 'gde_argument', {})).sent).toBe('gde_argument')

    const none = await enrol('https://guardian.example', undefined, {})
    expect(none.res.exitCode).toBe(4)
    expect(none.res.humanText).toContain('--token-stdin')
    expect((await enrol('https://guardian.example', undefined, { tokenStdin: true }, { stdin: '\n', env: { GUARDIAN_ENROLMENT_TOKEN: 'gde_env' } })).res.humanText).toContain('no enrolment token on standard input')
    const twice = await enrol('https://guardian.example', 'gde_argument', { tokenStdin: true }, { stdin: 'gde_from_stdin' })
    expect(twice.res.exitCode).toBe(4)
    expect(twice.sent).toBeNull()
  })

  it('refuses to send the token or credential over plaintext http to another machine unless told to', async () => {
    const plain = await enrol('http://guardian.example', 'gde_tok', {})
    expect(plain.res.exitCode).toBe(4)
    expect(plain.res.humanText).toContain('--allow-insecure-http')
    expect(plain.sent).toBeNull()
    expect(plain.saved).toBe(false)

    expect((await enrol('http://guardian.example', 'gde_tok', { allowInsecureHttp: true })).res.exitCode).toBe(0)
    expect((await enrol('http://127.0.0.1:3008', 'gde_tok', {})).res.exitCode).toBe(0)
    expect((await enrol('http://localhost:3008', 'gde_tok', {})).res.exitCode).toBe(0)
    for (const bad of ['guardian.example', 'https://ops:secret@guardian.example', 'https://guardian.example/?k=v', 'ftp://guardian.example']) {
      const refused = await enrol(bad, 'gde_tok', { allowInsecureHttp: true })
      expect({ bad, exitCode: refused.res.exitCode, sent: refused.sent }).toEqual({ bad, exitCode: 4, sent: null })
    }
  })
})

describe('reporting to the server', () => {
  it('queues a report the server cannot take yet, and fails on one it refuses without queueing it', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-cli-deliver-'))
    try {
      const target = path.join(dir, 'eicar.com')
      fs.writeFileSync(target, EICAR_TEST_STRING, 'ascii')
      let answer: { status: number, body: unknown } = { status: 201, body: { hostId: 1, nodeId: 'n-1', credential: 'gdh_x', feedKey: null } }
      const fetchImpl = (async () => new Response(JSON.stringify(answer.body), { status: answer.status, headers: { 'Content-Type': 'application/json' } })) as unknown as typeof fetch
      const ctx = { dataDir: path.join(dir, 'data'), fetchImpl }
      expect((await runEnrolCommand('https://guardian.example', 'gde_tok', { json: true, name: 'deliver-host' }, ctx)).exitCode).toBe(0)
      const spoolDir = path.join(dir, 'data', 'spool')
      const queued = () => fs.existsSync(spoolDir) ? fs.readdirSync(spoolDir).filter(f => f.endsWith('.json')).length : 0

      answer = { status: 503, body: { error: 'Service Unavailable' } }
      const later = await runScanCommand([target], { report: true }, ctx)
      expect(later.exitCode).toBe(2)
      expect(later.humanText).toContain('Reported:   queued offline')
      expect(queued()).toBe(1)

      answer = { status: 422, body: { error: 'scans[0].detections[0].path is required' } }
      const stderr: string[] = []
      const refused = await runScanCommand([target], { report: true }, { ...ctx, stderr: line => stderr.push(line) })
      expect(refused.exitCode).toBe(4)
      expect(refused.humanText).toContain('Reported:   not delivered: the server refused the report: scans[0].detections[0].path is required')
      expect((refused.data as { reported?: { error?: string } }).reported?.error).toContain('refused')
      expect(queued()).toBe(1)

      // A machine-readable format keeps stdout clean and says why on stderr.
      const sarif = await runScanCommand([target], { report: true, format: 'sarif' }, { ...ctx, stderr: line => stderr.push(line) })
      expect(sarif.exitCode).toBe(4)
      expect(stderr.at(-1)).toContain('the scan report was not delivered: the server refused the report')
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('engine fail-closed behaviour in the CLI', () => {
  const brokenEngine = {
    dbPath: '/nonexistent.zavdb',
    ffiLoader: async () => ({
      version: () => 'test',
      open: (): never => {
        throw new Error('database signature rejected')
      },
    }),
  }

  it('refuses to scan with a configured engine that cannot open', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-cli-failclosed-'))
    try {
      const sample = path.join(dir, 'file.txt')
      fs.writeFileSync(sample, 'hello')
      const res = await runScanCommand([sample], { json: true }, { dataDir: path.join(dir, 'data'), engineOptions: brokenEngine })
      expect(res.exitCode).toBe(4)
      expect((res.data as unknown as { error: string }).error).toContain('database signature rejected')

      const status = await runStatusCommand({ json: true }, { dataDir: path.join(dir, 'data'), engineOptions: brokenEngine })
      expect(status.exitCode).toBe(4)
      const doctor = await runDoctorCommand({ json: true }, { dataDir: path.join(dir, 'data'), engineOptions: brokenEngine })
      expect(doctor.data.checks.find(c => c.name === 'engine')?.status).toBe('fail')
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('does not let the EICAR-only baseline approve a restore', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-cli-restore-baseline-'))
    const dataDir = path.join(dir, 'data')
    try {
      // A file a real engine flagged, which the EICAR-only baseline sees as clean.
      const sample = path.join(dir, 'flagged.bin')
      fs.writeFileSync(sample, 'flagged by a real engine')
      const store = new QuarantineStore(path.join(dataDir, 'quarantine'))
      const record = store.quarantineFile(sample, { signature: 'Real.Engine.Detection', source: 'guardian', severity: 'high' })

      const refused = await runQuarantineCommand('restore', record.id, { json: true, yes: true }, { dataDir })
      expect(refused.exitCode).toBe(4)
      expect((refused.data as { error: string }).error).toContain('Cannot confirm the file is clean')
      expect(fs.existsSync(sample)).toBe(false)

      const overridden = await runQuarantineCommand('restore', record.id, { json: true, yes: true, override: true, reason: 'Operator accepts' }, { dataDir })
      expect(overridden.exitCode).toBe(0)
      expect(fs.readFileSync(sample, 'utf8')).toBe('flagged by a real engine')
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('the data directory', () => {
  it('is created private to its owner, and doctor warns when it is not', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-data-mode-'))
    try {
      const dir = path.join(root, 'fresh', 'data')
      await runDaemonCommand('status', { json: true }, { dataDir: dir })
      expect(fs.statSync(dir).mode & 0o777).toBe(0o700)
      expect(fs.statSync(path.dirname(dir)).mode & 0o777).toBe(0o700)

      const policyDir = path.join(root, 'policy', 'nested')
      savePolicyToFile(path.join(policyDir, 'policy.json'), defaultPolicy())
      expect(fs.statSync(policyDir).mode & 0o777).toBe(0o700)

      const check = async () => (await runDoctorCommand({ json: true }, { dataDir: dir })).data.checks.find(c => c.name === 'data directory')!
      expect((await check()).status).toBe('pass')
      fs.chmodSync(dir, 0o755)
      const open = await check()
      expect(open.status).toBe('warn')
      expect(open.detail).toContain('chmod 700')
    }
    finally {
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('loading the daemon service', () => {
  /** A service manager that records what it was asked and answers from `loaded` and `fails`. */
  function manager(state: { loaded: boolean, fails?: string }) {
    const calls: string[][] = []
    const run = (argv: string[]) => {
      calls.push(argv)
      if (argv[1] === 'print' || argv[1] === 'cat')
        return { status: state.loaded ? 0 : 1, output: '' }
      return { status: state.fails && argv.includes(state.fails) ? 5 : 0, output: state.fails && argv.includes(state.fails) ? 'Input/output error' : '' }
    }
    return { calls, run }
  }
  const mac = (changed: boolean) => ({ platform: 'darwin' as const, servicePath: '/Users/ops/Library/LaunchAgents/com.stacksjs.guardian.daemon.plist', label: 'com.stacksjs.guardian.daemon', changed, content: '' })
  const linux = (changed: boolean) => ({ platform: 'linux' as const, servicePath: '/etc/systemd/system/guardian-daemon.service', label: 'com.stacksjs.guardian.daemon', changed, content: '' })

  it('bootstraps a launchd agent, reloads it only when its file changed, and reports a failure', () => {
    const fresh = manager({ loaded: false })
    expect(activateDaemonService(mac(true), { run: fresh.run, uid: 501 })).toEqual({ ok: true, commands: [['launchctl', 'bootstrap', 'gui/501', mac(true).servicePath]] })

    const running = manager({ loaded: true })
    expect(activateDaemonService(mac(false), { run: running.run, uid: 501 })).toEqual({ ok: true, commands: [] })
    expect(activateDaemonService(mac(true), { run: running.run, uid: 501 }).commands).toEqual([
      ['launchctl', 'bootout', 'gui/501/com.stacksjs.guardian.daemon'],
      ['launchctl', 'bootstrap', 'gui/501', mac(true).servicePath],
    ])

    const failed = activateDaemonService(mac(true), { run: manager({ loaded: false, fails: 'bootstrap' }).run, uid: 501 })
    expect(failed.ok).toBe(false)
    expect(failed.error).toContain('launchctl bootstrap gui/501')
    expect(failed.error).toContain('Input/output error')
  })

  it('enables and starts a systemd unit, restarting it when its file changed', () => {
    expect(activateDaemonService(linux(true), { run: manager({ loaded: true }).run }).commands).toEqual([
      ['systemctl', 'daemon-reload'],
      ['systemctl', 'enable', 'guardian-daemon.service'],
      ['systemctl', 'restart', 'guardian-daemon.service'],
    ])
    expect(activateDaemonService(linux(false), { run: manager({ loaded: true }).run }).commands).toEqual([['systemctl', 'enable', '--now', 'guardian-daemon.service']])
  })

  it('stops and unloads the service before it is removed, and leaves one that is not loaded alone', () => {
    expect(deactivateDaemonService({ platform: 'darwin', uid: 501, run: manager({ loaded: true }).run }).commands).toEqual([['launchctl', 'bootout', 'gui/501/com.stacksjs.guardian.daemon']])
    expect(deactivateDaemonService({ platform: 'darwin', uid: 501, run: manager({ loaded: false }).run }).commands).toEqual([])
    expect(deactivateDaemonService({ platform: 'linux', run: manager({ loaded: true }).run }).commands).toEqual([['systemctl', 'disable', '--now', 'guardian-daemon.service']])
    expect(deactivateDaemonService({ platform: 'linux', run: manager({ loaded: false }).run }).commands).toEqual([])
  })

  it('does not start a service written to a directory of the operator\'s choosing', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-service-dir-'))
    const calls: string[][] = []
    try {
      const res = await runDaemonCommand('install', { serviceDir: dir, platform: 'linux' }, { dataDir: path.join(dir, 'data'), runServiceCommand: (argv) => {
        calls.push(argv)
        return { status: 0, output: '' }
      } })
      expect(res.exitCode).toBe(0)
      expect(res.humanText).toContain('not started')
      expect(calls).toEqual([])
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('daemon service command line and interval', () => {
  it('runs Bun and the script when installed from source, and quotes paths for each service manager', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-service-quote-'))
    try {
      const command = ['/opt/bun dir/bun', '/srv/guardian & co/bin/guardian.ts']
      const mac = installDaemonService({ platform: 'darwin', serviceDir: dir, dataDir: '/data/100%', command })
      expect(mac.content).toContain('<string>/opt/bun dir/bun</string>\n    <string>/srv/guardian &amp; co/bin/guardian.ts</string>')
      const linux = installDaemonService({ platform: 'linux', serviceDir: dir, dataDir: '/data/100%', command })
      expect(linux.content).toContain('ExecStart="/opt/bun dir/bun" "/srv/guardian & co/bin/guardian.ts" "daemon" "start" "--foreground"')
      expect(linux.content).toContain('Environment="GUARDIAN_DATA_DIR=/data/100%%"')
      // Not the script now running: buddy has a `daemon` command of its own.
      expect(guardianCliCommand()).toEqual([process.execPath, path.resolve(import.meta.dir, '../bin/guardian.ts')])

      // systemd expands `$` in a command line only, so only there is it doubled.
      const dollar = installDaemonService({ platform: 'linux', serviceDir: dir, dataDir: '/srv/a$b', command: ['/opt/a$b'], engineArgs: ['--db', '/srv/a$b/sig.zavdb'] })
      expect(dollar.content).toContain('ExecStart="/opt/a$$b" "daemon" "start" "--foreground" "--db" "/srv/a$$b/sig.zavdb"')
      expect(dollar.content).toContain('Environment="GUARDIAN_DATA_DIR=/srv/a$b"')
      expect(dollar.content).toContain('ReadWritePaths="/srv/a$b"')
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('refuses a plain `daemon start`, which used to exit after writing a pid file', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-daemon-start-'))
    try {
      const res = await runDaemonCommand('start', {}, { dataDir: dir })
      expect(res.exitCode).toBe(4)
      expect(res.humanText).toContain('--foreground')
      expect(fs.existsSync(path.join(dir, 'daemon.pid'))).toBe(false)
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('parses intervals with units and rejects what is not one', () => {
    expect(parseDurationMs('30000')).toBe(30_000)
    expect(parseDurationMs('500ms')).toBe(500)
    expect(parseDurationMs('30s')).toBe(30_000)
    expect(parseDurationMs('5m')).toBe(300_000)
    expect(parseDurationMs('1h')).toBe(3_600_000)
    expect(parseDurationMs('30 seconds')).toBeNull()
    expect(parseDurationMs('')).toBeNull()
    expect(parseDurationMs('-5s')).toBeNull()
    expect(normalizeIntervalMs(Number.NaN)).toBe(30_000)
    expect(normalizeIntervalMs(undefined)).toBe(30_000)
    expect(normalizeIntervalMs(1)).toBe(50)
  })
})

describe('host checks and audits that do not run', () => {
  it('fail instead of reporting a clean host, and report nothing', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-zav-missing-'))
    try {
      let reported = 0
      const fetchImpl = (async () => {
        reported++
        return new Response('{}')
      }) as unknown as typeof fetch
      const ctx = { dataDir: dir, fetchImpl, engineOptions: { zavBinary: path.join(dir, 'no-zav-here') } }
      saveEnrolmentConfig(path.join(dir, 'enrolment.json'), {
        serverUrl: 'https://guardian.local',
        hostId: 1,
        hostName: 'zav-missing',
        nodeId: 'node-1',
        credential: 'gdh_test',
        feedKey: null,
        enrolledAt: new Date().toISOString(),
      })

      const host = await runHostCommand({ report: true }, ctx)
      expect(host.exitCode).toBe(4)
      expect(host.humanText).toContain('host checks did not run')

      const broken = writeFakeZav(dir, 'zav-broken', '', 2, 'zav: cannot open CVE index: BadSignature')
      const audit = await runAuditCommand({ report: true }, { ...ctx, engineOptions: { zavBinary: broken } })
      expect(audit.exitCode).toBe(4)
      expect(audit.humanText).toContain('BadSignature')
      expect(reported).toBe(0)
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('what the CLI prints', () => {
  function capture() {
    const out: string[] = []
    const err: string[] = []
    return { out, err, ctx: { stdout: (line: string) => out.push(line), stderr: (line: string) => err.push(line) } }
  }

  it('puts an error on stderr as text, and on stdout as a JSON document that names it', () => {
    const text = capture()
    expect(writeCommandResult(commandError('no paths given.'), false, text.ctx)).toBe(4)
    expect(text).toMatchObject({ out: [], err: ['Error: no paths given.'] })

    const json = capture()
    expect(writeCommandResult(commandError('no paths given.'), true, json.ctx)).toBe(4)
    expect(json.err).toEqual([])
    expect(JSON.parse(json.out[0]!)).toEqual({ error: 'no paths given.' })
  })

  it('keeps a result that ran on stdout, even one that exits non-zero', () => {
    const found = capture()
    writeCommandResult({ exitCode: 3, data: { detections: 1 }, humanText: 'Detections: 1' }, false, found.ctx)
    // A report that was not delivered names its error below the top level: the scan still ran.
    writeCommandResult({ exitCode: 4, data: { reported: { error: 'refused' } }, humanText: 'Reported: not delivered' }, false, found.ctx)
    expect(found).toMatchObject({ out: ['Detections: 1', 'Reported: not delivered'], err: [] })
  })

  it('refuses a severity it does not know instead of throwing', async () => {
    for (const result of [
      await runScanCommand(['/nonexistent'], { minSeverity: 'severe' }),
      await runHostCommand({ minSeverity: 'severe' }),
      await runAuditCommand({ minSeverity: 'severe' }),
    ]) {
      expect(result.exitCode).toBe(4)
      expect((result.data as { error: string }).error).toContain('--min-severity "severe" is not a severity')
    }
  })

  it('registers the same commands and flags for buddy as for the guardian binary', () => {
    const commands = (app: CLI) => app.commands.map(c => ({ name: c.rawName, options: c.options.map(o => o.rawName).sort() }))
    const standalone = commands(createCLI()).filter(c => c.name !== '')
    const buddy = commands(registerGuardianCommands(cli('buddy'), { prefix: 'guardian:' }))
    expect(buddy).toEqual(standalone.map(c => ({ ...c, name: `guardian:${c.name}` })))
    expect(standalone.map(c => c.name)).toContain('watch [...paths]')
  })
})

describe('watching folders', () => {
  const enrol = (dir: string): void => saveEnrolmentConfig(path.join(dir, 'enrolment.json'), {
    serverUrl: 'https://guardian.local',
    hostId: 1,
    hostName: 'watcher',
    nodeId: 'node-1',
    credential: 'gdh_test',
    feedKey: null,
    enrolledAt: new Date().toISOString(),
  })

  it('refuses a folder that does not exist, and --report on a host that is not enrolled', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-watch-'))
    try {
      const missing = await runWatchCommand([path.join(dir, 'nope')], {}, { dataDir: dir })
      expect(missing).toMatchObject({ exitCode: 4, data: { error: expect.stringContaining('not a directory') } })
      const unenrolled = await runWatchCommand([dir], { report: true }, { dataDir: dir })
      expect(unenrolled).toMatchObject({ exitCode: 4, data: { error: expect.stringContaining('--report requires an enrolled host') } })
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('reports what --report finds to the server', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-watch-'))
    const watched = path.join(dir, 'inbox')
    fs.mkdirSync(watched)
    enrol(dir)
    const sent: Array<{ scans: Array<{ trigger: string, detections: unknown[] }> }> = []
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      sent.push(JSON.parse(String(init.body)))
      return new Response(JSON.stringify({ created: 1, replayed: 0 }), { status: 200, headers: { 'Content-Type': 'application/json' } })
    }) as unknown as typeof fetch
    try {
      // It has scanned a clean file by the time it is live, and says nothing of it to the server.
      const watching = await watchLive(watched, { report: true }, { dataDir: dir, fetchImpl })
      const dropped = path.join(watched, 'eicar.com')
      fs.writeFileSync(dropped, EICAR_TEST_STRING, 'ascii')
      await watching.scanned(dropped)
      const res = await watching.stop()
      expect(res.exitCode).toBe(2)
      expect(res.data.reported).toEqual({ sent: 1, queued: 0, failed: 0 })
      expect(sent).toHaveLength(1)
      expect(sent[0]!.scans[0]).toMatchObject({ trigger: 'realtime', detections: [expect.objectContaining({ signature: EICAR_SIGNATURE })] })
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('ends on Ctrl-C and prints what it saw', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-watch-'))
    const child = Bun.spawn(['bun', path.join(import.meta.dir, '../bin/guardian.ts'), 'watch', dir], {
      env: { ...process.env, GUARDIAN_DATA_DIR: path.join(dir, '.guardian') },
      stdout: 'pipe',
      stderr: 'pipe',
      timeout: 60_000,
      killSignal: 'SIGKILL',
    })
    try {
      // It says so on stderr once it is watching; before that there is nothing to interrupt.
      let said = ''
      const decoder = new TextDecoder()
      for await (const chunk of child.stderr) {
        said += decoder.decode(chunk, { stream: true })
        if (said.includes('Press Ctrl-C to stop.'))
          break
      }
      expect(said).toContain(`Watching ${path.resolve(dir)}. Press Ctrl-C to stop.`)
      child.kill('SIGINT')
      const exited = await Promise.race([child.exited, Bun.sleep(10_000).then(() => 'timeout' as const)])
      expect(exited).toBe(0)
      expect(await new Response(child.stdout).text()).toContain(`Watched ${path.resolve(dir)}: 0 event(s), 0 detection(s).`)
    }
    finally {
      child.kill('SIGKILL')
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }, 20_000)
})

describe('an engine socket that is down', () => {
  it('is reported by status and doctor rather than thrown', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-socket-down-'))
    const ctx = { dataDir: dir, engineOptions: { socketPath: path.join(dir, 'zavd.sock') } }
    try {
      const status = await runStatusCommand({}, ctx)
      expect(status.exitCode).toBe(4)
      expect(status.data).toMatchObject({ engine: { transport: 'socket', version: null, healthy: false } })
      expect(status.humanText).toContain('Engine:     version unknown (socket, offline)')

      const doctor = await runDoctorCommand({}, ctx)
      expect(doctor.exitCode).toBe(4)
      expect(doctor.data.checks.find(c => c.name === 'engine')).toMatchObject({ status: 'fail', detail: 'Engine unreachable via socket' })
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('a policy file that will not load', () => {
  it('is named by scan, status and the daemon heartbeat, which say the defaults apply', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-bad-policy-'))
    fs.writeFileSync(path.join(dir, 'policy.json'), '{"name": "server", "limits": ')
    const target = path.join(dir, 'clean.txt')
    fs.writeFileSync(target, 'fine\n')
    try {
      const warnings: string[] = []
      const scan = await runScanCommand([target], {}, { dataDir: dir, stderr: line => warnings.push(line) })
      expect(scan.exitCode).toBe(0)
      expect(warnings).toContainEqual(expect.stringMatching(/^Warning: policy\.json is not a valid policy \(.+\), so the built-in defaults apply\.$/))

      const status = await runStatusCommand({}, { dataDir: dir })
      expect(status.exitCode).toBe(4)
      expect(status.data).toMatchObject({ policy: { source: 'default', problem: expect.stringContaining('policy.json is not a valid policy') } })

      saveEnrolmentConfig(path.join(dir, 'enrolment.json'), {
        serverUrl: 'https://guardian.local',
        hostId: 1,
        hostName: 'bad-policy',
        nodeId: 'node-1',
        credential: 'gdh_test',
        feedKey: null,
        enrolledAt: new Date().toISOString(),
      })
      const heartbeats: Array<{ protection: { degradedReason?: string | null } }> = []
      const fetchImpl = (async (url: string, init?: RequestInit) => {
        if (String(url).endsWith('/api/ingest/heartbeat'))
          heartbeats.push(JSON.parse(String(init?.body)))
        return new Response(JSON.stringify({ ok: true, commands: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }) as unknown as typeof fetch
      await new GuardianDaemonAgent({ dataDir: dir, fetchImpl }).runTick()
      expect(heartbeats[0]?.protection.degradedReason).toContain('policy.json is not a valid policy')
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('scan progress', () => {
  it('is drawn in place on a terminal, cleared at the end, and never written as lines', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-progress-'))
    for (let i = 0; i < 50; i++)
      fs.writeFileSync(path.join(dir, `file-${i}.txt`), 'x'.repeat(1024))
    try {
      const lines: string[] = []
      const drawn: Array<string | null> = []
      const res = await runScanCommand([dir], {}, { dataDir: path.join(dir, '.guardian'), stderr: line => lines.push(line), progress: line => drawn.push(line) })
      expect(res.data.files).toBe(50)
      expect(lines.filter(l => l.startsWith('Scanning:'))).toEqual([])
      // Throttled: far fewer redraws than files, the first at once, and the line cleared after.
      expect(drawn.length).toBeGreaterThanOrEqual(2)
      expect(drawn.length).toBeLessThan(50)
      expect(drawn[0]).toMatch(/^Scanning: 1 file\(s\)/)
      expect(drawn.at(-1)).toBeNull()

      const quiet: Array<string | null> = []
      await runScanCommand([dir], { json: true }, { dataDir: path.join(dir, '.guardian'), progress: line => quiet.push(line) })
      expect(quiet).toEqual([])
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('the version Guardian reports', () => {
  it('is the one in @guardian/core\'s manifest, from --version to enrolment', async () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(import.meta.dir, '../../core/package.json'), 'utf8')) as { version: string }
    expect(GUARDIAN_VERSION).toBe(manifest.version)

    const printed = Bun.spawnSync(['bun', path.join(import.meta.dir, '../bin/guardian.ts'), '--version'], { stdout: 'pipe', timeout: 30_000 })
    expect(printed.stdout.toString()).toStartWith(`guardian/${GUARDIAN_VERSION} `)

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-version-'))
    let sent: { agentVersion?: string } = {}
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      sent = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ hostId: 1, nodeId: 'node-1', credential: 'gdh_x', feedKey: null }), { status: 201, headers: { 'Content-Type': 'application/json' } })
    }) as unknown as typeof fetch
    try {
      await runEnrolCommand('https://guardian.local', 'gde_tok', {}, { dataDir: dir, fetchImpl })
      expect(sent.agentVersion).toBe(GUARDIAN_VERSION)
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
