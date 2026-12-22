import { describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { QuarantineStore, writeFully } from '../src/quarantine'
import { quarantineDetections } from '../src/quarantine-detections'
import type { DetectionReport } from '../src/report'

const meta = { signature: 'Test.Signature', source: 'guardian' as const, severity: 'high' as const }

function workspace(): { dir: string, store: QuarantineStore, cleanup: () => void } {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-quarantine-safety-')))
  return {
    dir,
    store: new QuarantineStore(path.join(dir, 'vault')),
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  }
}

describe('quarantine store safety', () => {
  it('refuses a symlink and a FIFO without following or blocking on them', () => {
    const { dir, store, cleanup } = workspace()
    try {
      const target = path.join(dir, 'secret.txt')
      fs.writeFileSync(target, 'not malware')
      const link = path.join(dir, 'link.txt')
      fs.symlinkSync(target, link)
      expect(() => store.quarantineFile(link, meta)).toThrow(/symlink/)
      expect(fs.readFileSync(target, 'utf8')).toBe('not malware')

      const fifo = path.join(dir, 'pipe')
      expect(Bun.spawnSync(['mkfifo', fifo], { timeout: 10_000, killSignal: 'SIGKILL' }).exitCode).toBe(0)
      expect(() => store.quarantineFile(fifo, meta)).toThrow(/Not a regular file/)
      expect(store.list()).toEqual([])
    }
    finally {
      cleanup()
    }
  })

  it('never replaces a file that now exists at the restore path', async () => {
    const { dir, store, cleanup } = workspace()
    try {
      const file = path.join(dir, 'payload.bin')
      fs.writeFileSync(file, 'quarantined bytes')
      const rec = store.quarantineFile(file, meta)
      fs.writeFileSync(file, 'new file the user made since')

      await expect(store.restore(rec.id, { overrideSignature: true })).rejects.toThrow(/now exists/)
      expect(fs.readFileSync(file, 'utf8')).toBe('new file the user made since')
      expect(store.get(rec.id)?.state).toBe('held')
      expect(fs.readdirSync(dir).filter(n => n.includes('guardian-restore'))).toEqual([])
    }
    finally {
      cleanup()
    }
  })

  it('refuses to restore into a folder that was swapped for a link to somewhere else', async () => {
    const { dir, store, cleanup } = workspace()
    try {
      const folder = path.join(dir, 'downloads')
      const elsewhere = path.join(dir, 'protected')
      fs.mkdirSync(folder)
      fs.mkdirSync(elsewhere)
      const file = path.join(folder, 'tool')
      fs.writeFileSync(file, 'bytes')
      const rec = store.quarantineFile(file, meta)

      fs.renameSync(folder, path.join(dir, 'downloads-old'))
      fs.symlinkSync(elsewhere, folder)
      await expect(store.restore(rec.id, { overrideSignature: true })).rejects.toThrow(/not the one the file was quarantined from/)
      expect(fs.existsSync(path.join(elsewhere, 'tool'))).toBe(false)

      // An explicit destination is the operator's choice and is honoured.
      const chosen = path.join(dir, 'restored-copy')
      await store.restore(rec.id, { overrideSignature: true, destinationPath: chosen })
      expect(fs.readFileSync(chosen, 'utf8')).toBe('bytes')
    }
    finally {
      cleanup()
    }
  })

  it('records the path as given and restores through a folder alias that still names the same folder', async () => {
    const { dir, store, cleanup } = workspace()
    try {
      const real = path.join(dir, 'real')
      fs.mkdirSync(real)
      const alias = path.join(dir, 'alias')
      fs.symlinkSync(real, alias)
      const file = path.join(alias, 'sample.bin')
      fs.writeFileSync(file, 'bytes')

      const rec = store.quarantineFile(file, meta)
      expect(rec.originalPath).toBe(file)
      expect(fs.existsSync(path.join(real, 'sample.bin'))).toBe(false)
      await store.restore(rec.id, { overrideSignature: true })
      expect(fs.readFileSync(path.join(real, 'sample.bin'), 'utf8')).toBe('bytes')
    }
    finally {
      cleanup()
    }
  })

  it('restores the mode without setuid or setgid', async () => {
    const { dir, store, cleanup } = workspace()
    try {
      const file = path.join(dir, 'helper')
      fs.writeFileSync(file, 'bytes')
      fs.chmodSync(file, 0o4755)
      const rec = store.quarantineFile(file, meta)
      expect(rec.mode & 0o4000).toBe(0o4000)
      await store.restore(rec.id, { overrideSignature: true })
      expect(fs.statSync(file).mode & 0o7777).toBe(0o755)
      expect(fs.statSync(file).uid).toBe(process.getuid!())
    }
    finally {
      cleanup()
    }
  })

  it('keeps every record when two processes quarantine into one store at once', async () => {
    const { dir, store, cleanup } = workspace()
    const perProcess = 15
    const script = path.join(dir, 'worker.ts')
    fs.writeFileSync(script, `
import * as fs from 'node:fs'
import * as path from 'node:path'
import { QuarantineStore } from ${JSON.stringify(path.resolve(import.meta.dir, '../src/quarantine'))}
const [vault, work, tag, count] = process.argv.slice(2)
const store = new QuarantineStore(vault)
fs.mkdirSync(work, { recursive: true })
for (let i = 0; i < Number(count); i++) {
  const file = path.join(work, tag + '-' + i)
  fs.writeFileSync(file, tag + i)
  store.quarantineFile(file, { signature: 'Race', source: 'guardian', severity: 'low' })
}
`)
    const children = ['a', 'b'].map(tag => Bun.spawn(['bun', script, path.join(dir, 'vault'), path.join(dir, `work-${tag}`), tag, String(perProcess)], { stdout: 'ignore', stderr: 'pipe', timeout: 60_000, killSignal: 'SIGKILL' }))
    try {
      const codes = await Promise.all(children.map(c => c.exited))
      expect(codes).toEqual([0, 0])
      const records = store.list()
      expect(records.length).toBe(perProcess * 2)
      expect(new Set(records.map(r => r.id)).size).toBe(perProcess * 2)
      for (const r of records)
        expect(fs.existsSync(r.storedPath)).toBe(true)
      expect(store.prune({ olderThanDays: 0 }).orphanBlobs).toBe(0)
    }
    finally {
      for (const c of children)
        c.kill('SIGKILL')
      cleanup()
    }
  })
})

/** The version 1 vault, written as it was before version 2, to prove those blobs still read. */
function writeV1Blob(storedPath: string, id: string, plain: Uint8Array): void {
  const nonce = new Uint8Array(16).fill(7)
  const body = new Uint8Array(plain.byteLength)
  const idBytes = Buffer.from(`guardian-quarantine-v1:${id}`, 'utf8')
  for (let offset = 0, block = 0; offset < plain.byteLength; offset += 32, block++) {
    const counter = new Uint8Array(4)
    new DataView(counter.buffer).setUint32(0, block, false)
    const keystream = new Bun.CryptoHasher('sha256').update(idBytes).update(nonce).update(counter).digest()
    for (let j = 0; j < Math.min(32, plain.byteLength - offset); j++)
      body[offset + j] = plain[offset + j]! ^ keystream[j]!
  }
  fs.writeFileSync(storedPath, Buffer.concat([Buffer.from([0x47, 0x44, 0x51, 0x52, 0x00, 0x01]), nonce, body]), { mode: 0o600 })
}

describe('quarantining what a scan found', () => {
  const detection = (file: string): DetectionReport => ({ path: file, signature: 'Test', source: 'guardian', severity: 'high', sha256: '', action: 'reported' })

  it('takes the file a symlinked target points to, and keeps going past one it cannot take', () => {
    const { dir, store, cleanup } = workspace()
    try {
      const real = path.join(dir, 'real.bin')
      const link = path.join(dir, 'link.bin')
      const folder = path.join(dir, 'folder')
      const last = path.join(dir, 'last.bin')
      const kept = path.join(dir, 'kept.bin')
      fs.writeFileSync(real, 'one')
      fs.symlinkSync(real, link)
      fs.mkdirSync(folder)
      fs.writeFileSync(last, 'two')
      fs.writeFileSync(kept, 'three')
      const detections = [link, folder, last, kept].map(detection)
      const failures = quarantineDetections(store, { detections }, { skip: file => file === kept })
      expect(failures).toEqual([{ path: folder, error: expect.stringContaining('Not a regular file') }])
      expect(detections.map(d => d.action)).toEqual(['quarantined', 'reported', 'quarantined', 'reported'])
      expect(fs.existsSync(real)).toBe(false)
      expect(fs.existsSync(last)).toBe(false)
      expect(fs.existsSync(kept)).toBe(true)
    }
    finally {
      cleanup()
    }
  })

  it('writes every byte when the disk takes them a few at a time, and fails when it takes none', () => {
    const written: number[] = []
    writeFully(0, Uint8Array.from([1, 2, 3, 4, 5]), (_fd, bytes, offset) => {
      const part = bytes.subarray(offset, offset + 2)
      written.push(...part)
      return part.byteLength
    })
    expect(written).toEqual([1, 2, 3, 4, 5])
    expect(() => writeFully(0, Uint8Array.from([1]), () => 0)).toThrow('no more data')
  })
})

describe('quarantine vault', () => {
  // Past one read chunk, and not a multiple of any block size.
  const large = new Uint8Array(3 * 1024 * 1024 + 17).map((_, i) => (i * 31 + (i >> 11)) & 0xFF)

  it('stores a file larger than a chunk as version 2, and gives back exactly its bytes', async () => {
    const { dir, store, cleanup } = workspace()
    try {
      const file = path.join(dir, 'large.bin')
      fs.writeFileSync(file, large)
      const record = store.quarantineFile(file, meta)
      expect(record.size).toBe(large.byteLength)
      expect(record.sha256).toBe(new Bun.CryptoHasher('sha256').update(large).digest('hex'))
      const raw = fs.readFileSync(record.storedPath)
      expect([...raw.subarray(0, 6)]).toEqual([0x47, 0x44, 0x51, 0x52, 0x00, 0x02])
      expect(raw.byteLength).toBe(22 + large.byteLength)
      expect(raw.subarray(22).equals(Buffer.from(large))).toBe(false)
      expect(store.verify(record.id).ok).toBe(true)

      let scanned: Uint8Array | null = null
      await store.restore(record.id, { rescan: (bytes) => { scanned = bytes.slice(); return null } })
      expect(Buffer.from(scanned!).equals(Buffer.from(large))).toBe(true)
      expect(fs.readFileSync(file).equals(Buffer.from(large))).toBe(true)
    }
    finally {
      cleanup()
    }
  })

  it('still verifies and restores a version 1 blob', async () => {
    const { dir, store, cleanup } = workspace()
    try {
      const file = path.join(dir, 'old.bin')
      fs.writeFileSync(file, large)
      const record = store.quarantineFile(file, meta)
      writeV1Blob(record.storedPath, record.id, large)
      expect(store.verify(record.id).ok).toBe(true)
      await store.restore(record.id, { overrideSignature: true, reason: 'v1 read-back' })
      expect(fs.readFileSync(file).equals(Buffer.from(large))).toBe(true)
    }
    finally {
      cleanup()
    }
  })

  it('restores nothing from a blob cut short', async () => {
    const { dir, store, cleanup } = workspace()
    try {
      const file = path.join(dir, 'cut.bin')
      fs.writeFileSync(file, large)
      const record = store.quarantineFile(file, meta)
      fs.truncateSync(record.storedPath, 22 + 1024)
      expect(store.verify(record.id).ok).toBe(false)
      await expect(store.restore(record.id, { overrideSignature: true, reason: 'cut' })).rejects.toThrow(/Integrity failure/)
      await expect(store.restore(record.id, { rescan: () => null })).rejects.toThrow(/Integrity failure/)
      expect(fs.existsSync(file)).toBe(false)
      expect(fs.readdirSync(dir).filter(name => name.includes('guardian-restore'))).toEqual([])
      expect(store.get(record.id)!.state).toBe('held')
    }
    finally {
      cleanup()
    }
  })
})
