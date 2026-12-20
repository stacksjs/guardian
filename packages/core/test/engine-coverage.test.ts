import { afterEach, describe, expect, it } from 'bun:test'
import process from 'node:process'
import { EngineClient, EngineUnavailableError, defaultPolicy } from '../src/index'
import type { BufferScanVerdict, ZavFfiEngine, ZavFfiModule } from '../src/index'

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
const clean = new TextEncoder().encode('an ordinary file')

function policy(failClosed: boolean) {
  return { ...defaultPolicy(), failClosed }
}

const cleanVerdict: BufferScanVerdict = { clean: true, signature: null, source: 'guardian', severity: 'info', sha256: '', bytes: 0, containerPath: null }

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
