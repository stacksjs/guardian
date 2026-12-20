import { afterAll, afterEach, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { EngineClient, EngineUnavailableError, defaultPolicy, isCompiledExecutable, tryLoadZavFfi } from '../src/index'
import type { BufferScanVerdict, ZavFfiEngine, ZavFfiModule } from '../src/index'

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
const clean = new TextEncoder().encode('an ordinary file')

function policy(failClosed: boolean) {
  return { ...defaultPolicy(), failClosed }
}

const cleanVerdict: BufferScanVerdict = { outcome: 'clean', clean: true, signature: null, source: 'guardian', severity: 'info', sha256: '', bytes: 0, containerPath: null }

function fakeModule(open: (dbPath: string) => ZavFfiEngine): () => Promise<ZavFfiModule> {
  return async () => ({ version: () => 'test', open })
}

const brokenDb = fakeModule(() => {
  throw new Error('signature check failed')
})

describe('engine coverage and fail-closed open', () => {
  const savedDb = process.env.GUARDIAN_ZAV_DB
  afterEach(() => {
    if (savedDb === undefined)
      delete process.env.GUARDIAN_ZAV_DB
    else process.env.GUARDIAN_ZAV_DB = savedDb
  })

  it('reports the EICAR-only baseline when no database is configured', async () => {
    delete process.env.GUARDIAN_ZAV_DB
    const engine = new EngineClient({ policy: policy(true) })
    await engine.open()
    expect(engine.coverage()).toEqual({ mode: 'baseline', degradedReason: expect.stringContaining('no signature database') })
  })

  it('throws when a configured database cannot open and the policy is fail-closed', async () => {
    const engine = new EngineClient({ dbPath: '/nonexistent.zavdb', policy: policy(true), ffiLoader: brokenDb })
    await expect(engine.open()).rejects.toBeInstanceOf(EngineUnavailableError)
    expect(engine.coverage().degradedReason).toContain('signature check failed')
  })

  it('treats a missing native module like a database that cannot open', async () => {
    const engine = new EngineClient({ dbPath: '/nonexistent.zavdb', ffiLoader: async () => null })
    await expect(engine.open()).rejects.toThrow(/could not be loaded/)
  })

  it('falls back to the baseline, and says why, when the policy is fail-open', async () => {
    const engine = new EngineClient({ dbPath: '/nonexistent.zavdb', policy: policy(false), ffiLoader: brokenDb })
    await engine.open()
    expect(engine.coverage().mode).toBe('baseline')
    expect(engine.coverage().degradedReason).toContain('/nonexistent.zavdb')
  })

  it('takes the database from GUARDIAN_ZAV_DB', async () => {
    process.env.GUARDIAN_ZAV_DB = '/from-env.zavdb'
    let opened = ''
    const engine = new EngineClient({
      ffiLoader: fakeModule((dbPath) => {
        opened = dbPath
        return { scanBuffer: () => cleanVerdict }
      }),
    })
    await engine.open()
    expect(opened).toBe('/from-env.zavdb')
    expect(engine.coverage()).toEqual({ mode: 'native', degradedReason: null })
  })

  it('opens the native engine once, however often open() is called', async () => {
    let opens = 0
    const engine = new EngineClient({
      dbPath: '/db.zavdb',
      ffiLoader: fakeModule(() => {
        opens++
        return { scanBuffer: () => cleanVerdict }
      }),
    })
    await engine.open()
    await engine.open()
    await engine.open()
    expect(opens).toBe(1)
  })

  it('never lets the baseline approve a restore, but still reports what it matches', async () => {
    delete process.env.GUARDIAN_ZAV_DB
    const engine = new EngineClient()
    await engine.open()
    await expect(engine.restoreVerdict(clean)).rejects.toBeInstanceOf(EngineUnavailableError)
    expect(await engine.restoreVerdict(new TextEncoder().encode(EICAR))).toContain('Eicar')
  })
})

describe('native module sources', () => {
  it('recognises compiled executables by their embedded module paths', () => {
    expect(isCompiledExecutable('/$bunfs/root/guardian')).toBe(true)
    expect(isCompiledExecutable('B:\\~BUN\\root\\guardian.exe')).toBe(true)
    expect(isCompiledExecutable(path.join(import.meta.dir, 'engine-coverage.test.ts'))).toBe(false)
  })

  it('imports GUARDIAN_ZAV_FFI_MODULE only when development sources are allowed', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-ffi-source-'))
    const saved = process.env.GUARDIAN_ZAV_FFI_MODULE
    const marker = path.join(dir, 'imported')
    const module = path.join(dir, 'module.ts')
    fs.writeFileSync(module, `import { writeFileSync } from 'node:fs'
writeFileSync(${JSON.stringify(marker)}, 'yes')
export function version() { return 'env-module' }
export function open() { throw new Error('unused') }
`)
    try {
      process.env.GUARDIAN_ZAV_FFI_MODULE = module
      await tryLoadZavFfi({ allowDevelopmentSources: false })
      expect(fs.existsSync(marker)).toBe(false)

      const loaded = await tryLoadZavFfi({ allowDevelopmentSources: true })
      expect(fs.existsSync(marker)).toBe(true)
      expect(loaded?.version()).toBe('env-module')
    }
    finally {
      if (saved === undefined)
        delete process.env.GUARDIAN_ZAV_FFI_MODULE
      else process.env.GUARDIAN_ZAV_FFI_MODULE = saved
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('the native package adapter', () => {
  it('hashes an infected file through the descriptor it scanned, and only while it is unchanged', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-native-fd-'))
    const saved = process.env.GUARDIAN_ZAV_FFI_MODULE
    const reads = path.join(dir, 'reads.log')
    const module = path.join(dir, 'native.ts')
    // A stand-in for the package: it scans the descriptor it is given, flags any file holding
    // "MALWARE", and appends to a file holding "GROWS" while scanning it, as a writer might.
    fs.writeFileSync(module, `import * as fs from 'node:fs'
export function isAvailable() { return true }
export function version() { return 10203 }
export function openEngine() {
  const verdict = (text: string) => ({ verdict: text.includes('MALWARE') ? 'infected' : 'clean', signature: text.includes('MALWARE') ? 'Test.Malware' : null, offset: 0, bytesScanned: text.length, containerPath: null, limitEvent: 0 })
  return {
    scanFd(fd: number) {
      const text = fs.readFileSync(fd, 'utf8')
      fs.appendFileSync(${JSON.stringify(reads)}, 'fd\\n')
      if (text.includes('GROWS'))
        fs.appendFileSync(${JSON.stringify(path.join(dir, 'grows'))}, ' and more')
      return verdict(text)
    },
    scanPath(filePath: string) { fs.appendFileSync(${JSON.stringify(reads)}, 'path\\n'); return verdict(fs.readFileSync(filePath, 'utf8')) },
    scanBuffer(bytes: Uint8Array) { return verdict(new TextDecoder().decode(bytes)) },
    reload() {},
    queue() { throw new Error('unused') },
    close() {},
  }
}
`)
    try {
      process.env.GUARDIAN_ZAV_FFI_MODULE = module
      const native = await tryLoadZavFfi({ allowDevelopmentSources: true })
      const engine = await native!.open('/unused.zavdb')
      const steady = path.join(dir, 'steady')
      fs.writeFileSync(steady, 'MALWARE inside')
      const found = await engine.scanPath!(steady)
      expect(found.signature).toBe('Test.Malware')
      expect(found.sha256).toBe(new Bun.CryptoHasher('sha256').update('MALWARE inside').digest('hex'))

      // Changed between the scan and the hash: no digest rather than one of other bytes.
      const grows = path.join(dir, 'grows')
      fs.writeFileSync(grows, 'MALWARE inside GROWS')
      const changed = await engine.scanPath!(grows)
      expect(changed.signature).toBe('Test.Malware')
      expect(changed.sha256).toBe('')

      const clean = path.join(dir, 'clean')
      fs.writeFileSync(clean, 'nothing here')
      expect((await engine.scanPath!(clean)).sha256).toBe('')
      // Every file went to the engine as an open descriptor, none by path.
      expect(fs.readFileSync(reads, 'utf8').trim().split('\n')).toEqual(['fd', 'fd', 'fd'])
    }
    finally {
      if (saved === undefined)
        delete process.env.GUARDIAN_ZAV_FFI_MODULE
      else process.env.GUARDIAN_ZAV_FFI_MODULE = saved
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('excluded folders', () => {
  it('are not entered, and a pattern that excludes only some files in a folder still enters it', async () => {
    const tree = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-prune-'))
    const write = (rel: string) => {
      fs.mkdirSync(path.dirname(path.join(tree, rel)), { recursive: true })
      fs.writeFileSync(path.join(tree, rel), 'x')
    }
    for (const rel of ['app/main.ts', 'app/node_modules/pkg/index.js', 'cache/a.bin', 'build/app.js', 'build/app.css', 'build/sub/deep.js'])
      write(rel)
    // A folder the walk cannot read: entering it would count as unreadable.
    for (const locked of ['app/node_modules', 'cache'])
      fs.chmodSync(path.join(tree, locked), 0o000)
    try {
      const engine = new EngineClient({ policy: policy(false) })
      const report = await engine.scanPaths([tree], { exclude: ['**/node_modules/**', 'cache/*', 'build/*.js'] })
      expect(report.errors).toBe(0)
      expect(report.files).toBe(3)
    }
    finally {
      for (const locked of ['app/node_modules', 'cache'])
        fs.chmodSync(path.join(tree, locked), 0o755)
      fs.rmSync(tree, { recursive: true, force: true })
    }
  })
})

describe('what a scan counts', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-scan-count-'))
  afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

  it('follows a symlinked scan root, but no symlink inside it', async () => {
    const real = path.join(dir, 'real')
    fs.mkdirSync(real)
    fs.writeFileSync(path.join(real, 'eicar.com'), EICAR)
    const outside = path.join(dir, 'outside')
    fs.mkdirSync(outside)
    fs.writeFileSync(path.join(outside, 'eicar.com'), EICAR)
    fs.symlinkSync(outside, path.join(real, 'escape'))
    const link = path.join(dir, 'link')
    fs.symlinkSync(real, link)

    const report = await new EngineClient().scanPaths([link])
    expect(report.files).toBe(1)
    expect(report.detections.map(d => d.path)).toEqual([path.join(link, 'eicar.com')])
  })

  it('counts a target or folder it cannot read as an error', async () => {
    const report = await new EngineClient().scanPaths([path.join(dir, 'missing')])
    expect(report.errors).toBe(1)
    if (process.getuid?.() === 0)
      return
    const locked = path.join(dir, 'locked')
    fs.mkdirSync(path.join(locked, 'inner'), { recursive: true })
    fs.chmodSync(path.join(locked, 'inner'), 0o000)
    try {
      expect((await new EngineClient().scanPaths([locked])).errors).toBe(1)
    }
    finally {
      fs.chmodSync(path.join(locked, 'inner'), 0o700)
    }
  })

  it('counts limited and failed engine verdicts as such, never as scanned or clean', async () => {
    const tree = path.join(dir, 'verdicts')
    fs.mkdirSync(tree)
    for (const name of ['big.bin', 'broken.bin', 'old-module.bin', 'ok.txt'])
      fs.writeFileSync(path.join(tree, name), name)
    const verdicts: Record<string, Partial<BufferScanVerdict>> = {
      'big.bin': { outcome: 'limited', clean: false, signature: null },
      'broken.bin': { outcome: 'error', clean: false, signature: null },
      // An engine module from before outcomes: not clean and no signature is a failure.
      'old-module.bin': { outcome: undefined, clean: false, signature: null },
      'ok.txt': { outcome: 'clean', clean: true, signature: null },
    }
    const engine = new EngineClient({
      dbPath: '/db.zavdb',
      ffiLoader: fakeModule(() => ({
        scanBuffer: () => cleanVerdict,
        scanPath: filePath => ({ ...cleanVerdict, ...verdicts[path.basename(filePath)] }),
      })),
    })
    await engine.open()
    const report = await engine.scanPaths([tree])
    expect({ files: report.files, limited: report.limited, errors: report.errors, infected: report.infected }).toEqual({ files: 1, limited: 1, errors: 2, infected: 0 })
  })

  it('does not approve a restore the engine could not finish scanning', async () => {
    const engine = new EngineClient({
      dbPath: '/db.zavdb',
      ffiLoader: fakeModule(() => ({ scanBuffer: () => ({ ...cleanVerdict, outcome: 'limited', clean: false }) })),
    })
    await engine.open()
    await expect(engine.restoreVerdict(clean)).rejects.toThrow('the scan stopped at a limit')
  })
})
