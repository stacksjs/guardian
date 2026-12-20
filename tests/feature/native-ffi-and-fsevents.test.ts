import { describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { DesktopAgentService } from '../../app/Desktop/agent-service'
import { tryLoadZavFfi } from '../../packages/core/src/engine'
import { EICAR_SIGNATURE, EICAR_TEST_STRING, EngineClient } from '../../packages/core/src/index'

const REPO_ROOT = path.resolve(import.meta.dir, '../..')
const ZAV_CHECKOUT = process.env.GUARDIAN_ZAV_REPO
  || (fs.existsSync(path.resolve(REPO_ROOT, '../zig-anti-virus'))
    ? path.resolve(REPO_ROOT, '../zig-anti-virus')
    : path.resolve(REPO_ROOT, '../../Libraries/zig-anti-virus'))
const ZAV_BIN = process.env.GUARDIAN_ZAV_BIN || path.join(ZAV_CHECKOUT, 'zig-out/bin/zav')
const HAVE_ZAV = fs.existsSync(ZAV_BIN)
// Both tests drive the native library through bun:ffi, not just the CLI. A
// checkout can hold a built `zav` without `libzav` (a partial `zig build`),
// so the precondition is the module actually loading, not the binary existing.
const HAVE_NATIVE = HAVE_ZAV && (await tryLoadZavFfi()) !== null

describe('native @zig-utils/anti-virus FFI and macOS FSEvents integration (#51)', () => {
  it.skipIf(!HAVE_NATIVE)('scans real compiled .zavdb buffers, files, and reloads cleanly via bun:ffi', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-ffi-e2e-')))
    try {
      const db1 = path.join(dir, 'v1.zavdb')
      const db2 = path.join(dir, 'v2.zavdb')
      const ndb = path.join(dir, 'custom.ndb')
      fs.writeFileSync(ndb, 'Guardian.ReloadCheck:0:*:677561726469616e2d72656c6f6164\n')

      expect(Bun.spawnSync([ZAV_BIN, 'compile', '-o', db1]).exitCode).toBe(0)
      expect(Bun.spawnSync([ZAV_BIN, 'compile', '-o', db2, ndb]).exitCode).toBe(0)

      const client = new EngineClient({
        transport: 'in-process',
        dbPath: db1,
        allowUnsignedDb: true,
      })
      await client.open()
      try {
        expect(client.hasNativeFfi()).toBe(true)
        expect(await client.version()).toMatch(/^zav-ffi\/0\./)

        const eicarFile = path.join(dir, 'eicar.txt')
        const cleanFile = path.join(dir, 'clean.txt')
        fs.writeFileSync(eicarFile, EICAR_TEST_STRING)
        fs.writeFileSync(cleanFile, 'benign content for native FFI latency test')

        const t0 = performance.now()
        const fileHit = await client.scanFile(eicarFile)
        const latencyMs = performance.now() - t0
        expect(fileHit.clean).toBe(false)
        expect(fileHit.signature).toBe(EICAR_SIGNATURE)
        expect(latencyMs).toBeLessThan(200)

        const fileClean = await client.scanFile(cleanFile)
        expect(fileClean.clean).toBe(true)

        const probe = new TextEncoder().encode('payload guardian-reload test')
        expect((await client.scanBuffer(probe)).clean).toBe(true)
        await client.reload(db2)
        const afterReload = await client.scanBuffer(probe)
        expect(afterReload.clean).toBe(false)
        expect(afterReload.signature).toBe('Guardian.ReloadCheck')
      }
      finally {
        await client.close()
      }
    }
    finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it.skipIf(!HAVE_NATIVE || process.platform !== 'darwin')('runs DesktopAgentService on native macOS zav FSEvents and quarantines EICAR', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-desktop-fsevents-')))
    const dataDir = path.join(dir, 'data')
    const watchedDir = path.join(dir, 'Downloads')
    fs.mkdirSync(dataDir, { recursive: true })
    fs.mkdirSync(watchedDir, { recursive: true })

    const dbPath = path.join(dir, 'desktop.zavdb')
    expect(Bun.spawnSync([ZAV_BIN, 'compile', '-o', dbPath]).exitCode).toBe(0)

    const notifications: Array<{ title: string, body: string }> = []
    const service = new DesktopAgentService({
      dataDir,
      watchedFolders: [watchedDir],
      debounceMs: 50,
      engineOptions: {
        transport: 'in-process',
        dbPath,
        allowUnsignedDb: true,
      },
      onNotification: (title, body) => notifications.push({ title, body }),
    })

    try {
      await service.start()
      expect(service.getWatchMode()).toBe('zav-fsevents')

      await Bun.sleep(80)
      const dropPath = path.join(watchedDir, 'eicar-drop.bin')
      const started = performance.now()
      fs.writeFileSync(dropPath, EICAR_TEST_STRING)

      let quarantined = false
      while (performance.now() - started < 2000) {
        if (!fs.existsSync(dropPath) && notifications.length > 0) {
          quarantined = true
          break
        }
        await Bun.sleep(25)
      }
      const detectAndQuarantineMs = performance.now() - started
      const rssMiB = process.memoryUsage.rss() / (1024 * 1024)

      expect(quarantined).toBe(true)
      expect(detectAndQuarantineMs).toBeLessThan(2000)
      expect(notifications[0]?.body).toContain(EICAR_SIGNATURE)
      expect(rssMiB).toBeGreaterThan(0)
    }
    finally {
      await service.stop()
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })
})
