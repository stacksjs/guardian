import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import * as zlib from 'node:zlib'
import {
  EICAR_SIGNATURE,
  EICAR_TEST_STRING,
  EngineClient,
  GuardianApiClient,
  POLICY_LIMITS,
  QuarantineStore,
  defaultPolicy,
  diffPolicies,
  exitCodeForSeverity,
  isFindingSuppressed,
  loadEnrolmentConfig,
  loadPolicyFromFile,
  mergePolicies,
  saveEnrolmentConfig,
  savePolicyToFile,
  shouldExcludePath,
  startClamdMockServer,
  validatePolicy,
  validateScanReportForIngest,
  tryLoadZavFfi,
} from '../src/index'

/** Build a valid minimal uncompressed or deflated ZIP archive containing one file. */
function makeZip(filename: string, content: Uint8Array, deflate = true): Uint8Array {
  const nameBuf = Buffer.from(filename, 'utf8')
  const rawBuf = Buffer.from(content)
  const dataBuf = deflate ? zlib.deflateRawSync(rawBuf) : rawBuf
  const method = deflate ? 8 : 0

  // Local file header (30 bytes)
  const local = Buffer.alloc(30 + nameBuf.length)
  local.writeUInt32LE(0x04034B50, 0)
  local.writeUInt16LE(20, 4)
  local.writeUInt16LE(0, 6)
  local.writeUInt16LE(method, 8)
  local.writeUInt32LE(0, 14) // crc32 omitted for minimal test fixture
  local.writeUInt32LE(dataBuf.length, 18)
  local.writeUInt32LE(rawBuf.length, 22)
  local.writeUInt16LE(nameBuf.length, 26)
  local.writeUInt16LE(0, 28)
  nameBuf.copy(local, 30)

  // Central directory header (46 bytes)
  const central = Buffer.alloc(46 + nameBuf.length)
  central.writeUInt32LE(0x02014B50, 0)
  central.writeUInt16LE(20, 4)
  central.writeUInt16LE(20, 6)
  central.writeUInt16LE(method, 10)
  central.writeUInt32LE(dataBuf.length, 20)
  central.writeUInt32LE(rawBuf.length, 24)
  central.writeUInt16LE(nameBuf.length, 28)
  nameBuf.copy(central, 46)

  // End of central directory (22 bytes)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054B50, 0)
  eocd.writeUInt16LE(1, 8)
  eocd.writeUInt16LE(1, 10)
  eocd.writeUInt32LE(central.length, 12)
  eocd.writeUInt32LE(local.length + dataBuf.length, 16)

  const combined = Buffer.concat([local, dataBuf, central, eocd])
  return new Uint8Array(combined.buffer, combined.byteOffset, combined.byteLength)
}

describe('@guardian/core engine client', () => {
  let tmpDir: string
  let eicarFile: string
  let zippedEicarFile: string
  let cleanFile: string
  let unixServer: { address: string, close: () => Promise<void> }
  let tcpServer: { address: string, close: () => Promise<void> }

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-core-test-'))
    eicarFile = path.join(tmpDir, 'eicar.com')
    zippedEicarFile = path.join(tmpDir, 'eicar.zip')
    cleanFile = path.join(tmpDir, 'clean.txt')

    fs.writeFileSync(eicarFile, EICAR_TEST_STRING, 'ascii')
    fs.writeFileSync(zippedEicarFile, makeZip('inner/eicar.com', Buffer.from(EICAR_TEST_STRING, 'ascii'), true))
    fs.writeFileSync(cleanFile, 'completely benign text file\n', 'utf8')

    unixServer = await startClamdMockServer({ socketPath: path.join(tmpDir, 'zavd.sock') })
    tcpServer = await startClamdMockServer({ port: 0 })
  })

  afterAll(async () => {
    await unixServer.close()
    await tcpServer.close()
    fs.rmSync(tmpDir, { recursive: true, force: true })
  })

  it('scans plain and zipped EICAR identically through in-process and Unix socket paths', async () => {
    const inProc = new EngineClient({ transport: 'in-process' })
    const sock = new EngineClient({ transport: 'socket', socketPath: unixServer.address })

    expect(await sock.ping()).toBe(true)
    expect(await sock.version()).toContain('zavd')

    const plainInProc = await inProc.scanFile(eicarFile)
    const plainSock = await sock.scanFile(eicarFile)
    expect(plainInProc.clean).toBe(false)
    expect(plainInProc.signature).toBe(EICAR_SIGNATURE)
    expect(plainSock.clean).toBe(plainInProc.clean)
    expect(plainSock.signature).toBe(plainInProc.signature)
    expect(plainSock.sha256).toBe(plainInProc.sha256)

    const zipInProc = await inProc.scanFile(zippedEicarFile)
    const zipSock = await sock.scanFile(zippedEicarFile)
    expect(zipInProc.clean).toBe(false)
    expect(zipInProc.signature).toBe(EICAR_SIGNATURE)
    expect(zipInProc.containerPath).toBe('inner/eicar.com')
    expect(zipSock.clean).toBe(false)
    expect(zipSock.signature).toBe(EICAR_SIGNATURE)

    const cleanInProc = await inProc.scanFile(cleanFile)
    const cleanSock = await sock.scanFile(cleanFile)
    expect(cleanInProc.clean).toBe(true)
    expect(cleanSock.clean).toBe(true)
  })

  it('scans over TCP socket and produces a valid P10.02 ScanReport', async () => {
    const [, portStr] = tcpServer.address.split(':')
    const client = new EngineClient({ transport: 'socket', tcpHost: '127.0.0.1', tcpPort: Number(portStr) })
    const report = await client.scanPaths([tmpDir], { exclude: ['**/zavd.sock'] })
    expect(report.files).toBe(3)
    expect(report.infected).toBe(2)
    expect(validateScanReportForIngest(report)).toEqual([])
  })

  it('delegates to an injected FFI engine when available', async () => {
    let reloadedPath = ''
    const client = new EngineClient({
      transport: 'in-process',
      dbPath: '/tmp/test.zavdb',
      ffiLoader: async () => ({
        version: () => '0.1.0-ffi',
        open: () => ({
          scanBuffer: bytes => ({
            clean: false,
            signature: 'Guardian.FFI.Test',
            source: 'guardian',
            severity: 'critical',
            sha256: new Bun.CryptoHasher('sha256').update(bytes).digest('hex'),
            bytes: bytes.byteLength,
          }),
          reload: (p) => { reloadedPath = p },
        }),
      }),
    })
    await client.open()
    expect(await client.version()).toBe('zav-ffi/0.1.0-ffi')
    const res = await client.scanBuffer(new Uint8Array([1, 2, 3]))
    expect(res.signature).toBe('Guardian.FFI.Test')
    expect(res.severity).toBe('critical')
    await client.reload('/tmp/next.zavdb')
    expect(reloadedPath).toBe('/tmp/next.zavdb')
    await client.close()
  })
})

describe('@guardian/core quarantine store', () => {
  it('moves, verifies, guards restore on matching signature, preserves bytes and POSIX mode, and deletes', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-quarantine-test-'))
    try {
      const store = new QuarantineStore(path.join(dir, 'quarantine'))
      const samplePath = path.join(dir, 'payload.sh')
      const content = Buffer.from(`${EICAR_TEST_STRING}\n`, 'ascii')
      fs.writeFileSync(samplePath, content, { mode: 0o751 })
      fs.chmodSync(samplePath, 0o751)

      const record = store.quarantineFile(samplePath, {
        signature: EICAR_SIGNATURE,
        source: 'clamav',
        severity: 'high',
      })
      expect(fs.existsSync(samplePath)).toBe(false)
      expect(fs.existsSync(record.storedPath)).toBe(true)
      expect(fs.statSync(record.storedPath).mode & 0o777).toBe(0o600)
      expect(store.verify(record.id).ok).toBe(true)

      // Refuses restore while signature still matches unless overrideSignature is set
      await expect(store.restore(record.id, {
        rescan: () => EICAR_SIGNATURE,
      })).rejects.toThrow(/overrideSignature/)

      const restored = await store.restore(record.id, {
        rescan: () => EICAR_SIGNATURE,
        overrideSignature: true,
        restoredBy: 'ops@example.com',
        reason: 'Verified test fixture',
      })
      expect(restored.state).toBe('restored')
      expect(restored.restoreOverride).toBe(true)
      expect(restored.restoredBy).toBe('ops@example.com')
      expect(fs.existsSync(samplePath)).toBe(true)
      expect(fs.readFileSync(samplePath)).toEqual(content)
      expect(fs.statSync(samplePath).mode & 0o777).toBe(0o751)

      // Quarantine again and permanently delete
      const second = store.quarantineFile(samplePath, {
        signature: EICAR_SIGNATURE,
        source: 'clamav',
        severity: 'high',
      })
      const removed = store.remove(second.id, { deletedBy: 'ops@example.com', reason: 'Confirmed malware' })
      expect(removed.state).toBe('deleted')
      expect(fs.existsSync(second.storedPath)).toBe(false)
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('@guardian/core policy, reports, and API client', () => {
  it('validates, persists, merges, diffs, and evaluates policy exclusions and suppressions', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-policy-test-'))
    try {
      const base = defaultPolicy('production')
      expect(validatePolicy(base)).toEqual([])
      const policyFile = path.join(dir, 'policy.json')
      savePolicyToFile(policyFile, base)
      const loaded = loadPolicyFromFile(policyFile)
      expect(loaded).toEqual(base)

      const updated = mergePolicies(loaded, {
        failClosed: false,
        exclusions: ['**/tmp/**'],
        suppressions: [
          { findingKey: 'ssh.port', reason: 'Bastion host', expiresAt: '2099-01-01T00:00:00Z' },
          { findingKey: 'old.finding', reason: 'Expired', expiresAt: '2020-01-01T00:00:00Z' },
        ],
      })
      const diff = diffPolicies(loaded, updated)
      expect(diff.map(d => d.field)).toContain('failClosed')
      expect(diff.map(d => d.field)).toContain('exclusions')
      expect(shouldExcludePath('/srv/app/node_modules/pkg/index.js', updated)).toBe(true)
      expect(shouldExcludePath('/srv/app/tmp/file.bin', updated)).toBe(true)
      expect(shouldExcludePath('/srv/app/uploads/avatar.png', updated)).toBe(false)
      expect(isFindingSuppressed('ssh.port', updated)).toBe(true)
      expect(isFindingSuppressed('old.finding', updated)).toBe(false)
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('refuses a description or schedule longer than a saved policy keeps, and a description that is not text', () => {
    const base = defaultPolicy('production')
    expect(validatePolicy({ ...base, description: 'x'.repeat(POLICY_LIMITS.descriptionLength) })).toEqual([])
    expect(validatePolicy({ ...base, description: 'x'.repeat(POLICY_LIMITS.descriptionLength + 1) })).toEqual([`description must be at most ${POLICY_LIMITS.descriptionLength} characters`])
    expect(validatePolicy({ ...base, description: 42 as never })).toEqual([`description must be at most ${POLICY_LIMITS.descriptionLength} characters`])
    expect(validatePolicy({ ...base, description: null as never })).toEqual([])
    expect(validatePolicy({ ...base, schedule: '0 3 * * *' })).toEqual([])
    expect(validatePolicy({ ...base, schedule: '*'.repeat(POLICY_LIMITS.scheduleLength + 1) })).toEqual([`schedule must be a cron string of at most ${POLICY_LIMITS.scheduleLength} characters, or null`])
  })

  it('maps severity to CLI exit codes', () => {
    expect(exitCodeForSeverity(null)).toBe(0)
    expect(exitCodeForSeverity('info')).toBe(1)
    expect(exitCodeForSeverity('low')).toBe(1)
    expect(exitCodeForSeverity('medium')).toBe(2)
    expect(exitCodeForSeverity('high')).toBe(2)
    expect(exitCodeForSeverity('critical')).toBe(3)
    expect(exitCodeForSeverity(null, true)).toBe(4)
  })

  it('enrols, sends heartbeats, and persists enrolment config with 0600 permissions', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-api-test-'))
    try {
      const calls: Array<{ url: string, method: string, auth: string | null }> = []
      const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input)
        const headers = new Headers(init?.headers)
        calls.push({ url, method: init?.method ?? 'GET', auth: headers.get('authorization') })
        if (url.endsWith('/api/hosts/enrol')) {
          return new Response(JSON.stringify({
            hostId: 7,
            nodeId: 'node-abc',
            credential: 'gdh_secret123',
            feedKey: null,
          }), { status: 201, headers: { 'Content-Type': 'application/json' } })
        }
        return new Response(JSON.stringify({ ok: true, pendingCommands: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }) as typeof fetch

      const client = new GuardianApiClient({ baseUrl: 'https://guardian.example', fetchImpl: fakeFetch })
      const enrolled = await client.enrol({ token: 'gde_token', name: 'web-1', platform: 'linux' })
      expect(enrolled.hostId).toBe(7)
      client.setCredential(enrolled.credential)
      const hb = await client.heartbeat({ agentVersion: '0.1.0' })
      expect(hb.ok).toBe(true)
      expect(calls[1]?.auth).toBe('Bearer gdh_secret123')

      const configPath = path.join(dir, 'enrolment.json')
      saveEnrolmentConfig(configPath, {
        serverUrl: client.baseUrl,
        hostId: enrolled.hostId,
        hostName: 'web-1',
        nodeId: enrolled.nodeId,
        credential: enrolled.credential,
        feedKey: enrolled.feedKey,
        enrolledAt: new Date().toISOString(),
      })
      expect(fs.statSync(configPath).mode & 0o777).toBe(0o600)
      expect(loadEnrolmentConfig(configPath)?.nodeId).toBe('node-abc')
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('loads native @zig-utils/anti-virus FFI against a real compiled .zavdb with atomic reload when available', async () => {
    const repoRoot = path.resolve(import.meta.dir, '../../..')
    const zavCheckout = process.env.GUARDIAN_ZAV_REPO
      || (fs.existsSync(path.resolve(repoRoot, '../zig-anti-virus'))
        ? path.resolve(repoRoot, '../zig-anti-virus')
        : path.resolve(repoRoot, '../../Libraries/zig-anti-virus'))
    const zavBin = process.env.GUARDIAN_ZAV_BIN || path.join(zavCheckout, 'zig-out/bin/zav')
    // Needs both the zav CLI and the built shared library the FFI module loads.
    if (!fs.existsSync(zavBin) || !await tryLoadZavFfi())
      return

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-ffi-core-'))
    try {
      const db1 = path.join(dir, 'db1.zavdb')
      const db2 = path.join(dir, 'db2.zavdb')
      const ndb2 = path.join(dir, 'reload.ndb')
      fs.writeFileSync(ndb2, 'Test.CoreReload:0:*:72656c6f6164656421\n')

      const c1 = Bun.spawnSync([zavBin, 'compile', '-o', db1])
      expect(c1.exitCode).toBe(0)
      const c2 = Bun.spawnSync([zavBin, 'compile', '-o', db2, ndb2])
      expect(c2.exitCode).toBe(0)

      const client = new EngineClient({
        transport: 'in-process',
        dbPath: db1,
        allowUnsignedDb: true,
      })
      await client.open()
      try {
        expect(client.hasNativeFfi()).toBe(true)
        expect(await client.version()).toMatch(/^zav-ffi\//)

        const eicar = await client.scanBuffer(new TextEncoder().encode(EICAR_TEST_STRING))
        expect(eicar.clean).toBe(false)
        expect(eicar.signature).toBe(EICAR_SIGNATURE)

        const reloadedPayload = new TextEncoder().encode('buffer reloaded! payload')
        expect((await client.scanBuffer(reloadedPayload)).clean).toBe(true)

        await client.reload(db2)
        const afterReload = await client.scanBuffer(reloadedPayload)
        expect(afterReload.clean).toBe(false)
        expect(afterReload.signature).toBe('Test.CoreReload')
      }
      finally {
        await client.close()
      }
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
