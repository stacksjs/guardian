import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { registerNativeEngine, tryLoadZavFfi } from '../../packages/core/src/engine'
import { engineEntrySource, hostTarget, nativeEngine, outputDir } from '../../scripts/native-engine'
import { engineAvailable, ZAV_BIN, ZAV_CHECKOUT, ZAV_RUN } from '../support/zav'

const root = path.resolve(import.meta.dir, '../..')
const libraryFile = process.platform === 'darwin' ? 'libzav.dylib' : 'libzav.so'
const HAVE_ENGINE = process.platform !== 'win32' && engineAvailable(
  fs.existsSync(ZAV_BIN) && fs.existsSync(path.join(ZAV_CHECKOUT, 'zig-out/lib', libraryFile)),
  `${ZAV_CHECKOUT} has no built zav and ${libraryFile} (run \`zig build && zig build lib\`, or set GUARDIAN_ZAV_REPO)`,
)

let dir = ''
beforeAll(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-compiled-'))
})
afterAll(() => {
  fs.rmSync(dir, { recursive: true, force: true })
})

describe('the engine a build compiles in', () => {
  it('is none when no checkout is named, and an error when the one named cannot provide it', () => {
    expect(nativeEngine(hostTarget(), '')).toBeNull()
    expect(() => nativeEngine(hostTarget(), dir)).toThrow('is not a zig-anti-virus checkout')

    const repo = path.join(dir, 'checkout')
    fs.mkdirSync(path.join(repo, 'ts'), { recursive: true })
    fs.writeFileSync(path.join(repo, 'ts', 'index.ts'), '')
    expect(() => nativeEngine(hostTarget(), repo)).toThrow(`has no library for ${hostTarget()}`)

    // A library built for this machine is never shipped to another kind.
    const other = hostTarget() === 'linux-x64' ? 'linux-arm64' : 'linux-x64'
    fs.mkdirSync(path.join(repo, 'zig-out', 'lib'), { recursive: true })
    fs.writeFileSync(path.join(repo, 'zig-out', 'lib', libraryFile), '')
    fs.writeFileSync(path.join(repo, 'zig-out', 'lib', 'libzav.so'), '')
    expect(nativeEngine(hostTarget(), repo)?.library).toBe(path.join(repo, 'zig-out', 'lib', libraryFile))
    expect(() => nativeEngine(other, repo)).toThrow(`has no library for ${other}`)
    fs.mkdirSync(path.join(repo, 'prebuilt', other), { recursive: true })
    fs.writeFileSync(path.join(repo, 'prebuilt', other, 'libzav.so'), '')
    expect(nativeEngine(other, repo)?.library).toBe(path.join(repo, 'prebuilt', other, 'libzav.so'))
  })

  it('is registered before the program starts', () => {
    const engine = { module: '/engine/ts/index.ts', library: '/engine/libzav.so' }
    const cli = engineEntrySource(engine, { program: '/app/cli.ts', embedLibrary: true })
    expect(cli.indexOf('ZAV_LIB_PATH = library')).toBeGreaterThan(-1)
    expect(cli.indexOf('registerNativeEngine(engine)')).toBeGreaterThan(cli.indexOf('ZAV_LIB_PATH = library'))
    expect(cli.indexOf('import("/app/cli.ts")')).toBeGreaterThan(cli.indexOf('registerNativeEngine(engine)'))
    // The app loads the library signed in its bundle, so nothing is carried in the executable.
    const app = engineEntrySource(engine, { program: '/app/Agent.ts', embedLibrary: false })
    expect(app).not.toContain('libzav')
    expect(app.indexOf('import("/app/Agent.ts")')).toBeGreaterThan(app.indexOf('registerNativeEngine(engine)'))
  })

  it('is the only one the core then loads', async () => {
    try {
      registerNativeEngine({ version: () => 10203, openEngine: () => { throw new Error('unused') } })
      expect((await tryLoadZavFfi({ allowDevelopmentSources: true }))?.version()).toBe('1.2.3')
      registerNativeEngine({ isAvailable: () => false, openEngine: () => { throw new Error('unused') } })
      expect(await tryLoadZavFfi({ allowDevelopmentSources: true })).toBeNull()
    }
    finally {
      registerNativeEngine(null)
    }
  })

  it('goes where --out-dir says', () => {
    expect(outputDir([], '/default')).toBe('/default')
    expect(outputDir(['--all', '--out-dir', '/elsewhere'], '/default')).toBe('/elsewhere')
    expect(() => outputDir(['--out-dir', '--all'], '/default')).toThrow('--out-dir needs a folder')
  })
})

describe.skipIf(!HAVE_ENGINE)('a compiled guardian', () => {
  it('scans with real signatures on its own, whatever library the environment names', () => {
    const out = path.join(dir, 'bin')
    const build = Bun.spawnSync(['bun', path.join(root, 'scripts/build-cli.ts'), '--out-dir', out], {
      cwd: root,
      env: { ...process.env, GUARDIAN_ZAV_REPO: ZAV_CHECKOUT },
      stdout: 'pipe',
      stderr: 'pipe',
      ...ZAV_RUN,
    })
    expect(build.stderr.toString()).not.toContain('without the zav engine')
    expect(build.exitCode).toBe(0)

    // A signature only this database knows: finding it takes the engine, not the EICAR baseline.
    const signatures = path.join(dir, 'local.ndb')
    fs.writeFileSync(signatures, `Guardian.Compiled.Test:0:*:${Buffer.from('guardian-compiled-marker').toString('hex')}\n`)
    const database = path.join(dir, 'local.zavdb')
    expect(Bun.spawnSync([ZAV_BIN, 'compile', '-o', database, signatures], ZAV_RUN).exitCode).toBe(0)
    const infected = path.join(dir, 'sample.bin')
    fs.writeFileSync(infected, 'before guardian-compiled-marker after')

    // Copied away from the build, so nothing beside it can help.
    const alone = path.join(dir, 'alone', 'guardian')
    fs.mkdirSync(path.dirname(alone))
    fs.copyFileSync(path.join(out, `guardian-${hostTarget()}`), alone)
    fs.chmodSync(alone, 0o755)
    const scan = (...flags: string[]) => Bun.spawnSync([alone, 'scan', infected, '--db', database, '--json', ...flags], {
      cwd: path.dirname(alone),
      env: { ...process.env, ZAV_ALLOW_UNSIGNED: '', GUARDIAN_DATA_DIR: path.join(dir, 'data'), GUARDIAN_ZAV_FFI_MODULE: '/nonexistent.ts', ZAV_LIB_PATH: '/nonexistent.so' },
      stdout: 'pipe',
      stderr: 'pipe',
      ...ZAV_RUN,
    })
    // zav signs no database it compiles on a host, so one is used only when the operator says so,
    // and the refusal says how.
    const refused = scan()
    expect(refused.exitCode).toBe(4)
    expect(refused.stdout.toString()).toContain('accept it with --allow-unsigned')

    const found = scan('--allow-unsigned')
    expect(found.stdout.toString()).toContain('Guardian.Compiled.Test')
    expect(found.exitCode).toBe(2)
  }, 240_000)
})
