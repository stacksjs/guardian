/**
 * Local host quarantine store: moves detected files out of reach with non-executable permissions,
 * persists an atomic metadata index, and supports audited restore (preserving bytes and POSIX mode)
 * and permanent deletion.
 *
 * The agents that use it run as root or with Full Disk Access, in folders other users can write
 * to, so every step assumes the paths can change underneath it:
 *
 * - The index is read and rewritten only under a cross-process lock (`index.lock`), so the
 *   daemon, the CLI and the desktop agent never lose each other's records.
 * - A file is read through a descriptor opened with O_NOFOLLOW, and it is unlinked only if the
 *   path still names the same file (device and inode) in the same canonical folder.
 * - Its record is in the index before the original is unlinked, so a crash can leave a
 *   redundant copy but never a file that is gone from both places.
 * - A restore writes a fresh, randomly named temporary file (O_CREAT | O_EXCL | O_NOFOLLOW)
 *   into the canonical parent folder. It gives the file back to its recorded owner, never
 *   restores setuid or setgid bits, and links it into place without replacing anything that
 *   now exists at the path. Restoring to the original location also requires that folder to be
 *   the same directory (device and inode) it was at quarantine.
 *
 * Node has no unlinkat or openat, so a folder swapped between the final check and the system
 * call can still redirect that one call. The checks run immediately before each call to keep
 * that window as small as Node allows.
 */
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'
import { acquireLock } from './feeds/files'
import { FeedError } from './feeds/format'
import type { DetectionSource, Severity } from './report'

const LOCK_WAIT_MS = 10_000

/**
 * A held file is stored framed and scrambled, so its bytes never sit on disk where another
 * scanner, an indexer or a careless double-click would meet them as they were. This keeps them
 * from being recognised or run; it is not secrecy, as the key comes from the record's id.
 *
 * The frame is "GDQR", a zero byte, a version byte, then a 16-byte nonce. Version 2 is
 * AES-256-CTR, the key the SHA-256 of `guardian-quarantine-v2:<id>` and the nonce its counter.
 * Version 1, still read, XORs each 32-byte block with SHA-256(`guardian-quarantine-v1:<id>`,
 * nonce, block number). A blob without the frame is an older plain copy, also still read.
 */
const VAULT_PREFIX = [0x47, 0x44, 0x51, 0x52, 0x00] // "GDQR\0"
const VAULT_V1 = 0x01
const VAULT_V2 = 0x02
const VAULT_MAGIC_BYTES = VAULT_PREFIX.length + 1
const VAULT_NONCE_BYTES = 16
const VAULT_HEADER_BYTES = VAULT_MAGIC_BYTES + VAULT_NONCE_BYTES
/** How much of a file is read, scrambled and written at a time; a multiple of the v1 block. */
const VAULT_CHUNK_BYTES = 1024 * 1024

export type QuarantineState = 'held' | 'restored' | 'deleted'

export interface QuarantineRecord {
  id: string
  originalPath: string
  storedPath: string
  size: number
  mode: number
  sha256: string
  signature: string
  source: DetectionSource
  severity: Severity
  state: QuarantineState
  quarantinedAt: string
  restoredAt: string | null
  restoredBy: string | null
  restoreOverride: boolean
  restoreReason: string | null
  deletedAt: string | null
  deletedBy: string | null
  deleteReason: string | null
  /** Owner of the original file, given back on restore when the agent runs as root. */
  uid?: number
  gid?: number
  /** Identity of the folder the file was taken from, checked before restoring into it. */
  parentDev?: number
  parentIno?: number
}

interface QuarantineIndexFile {
  version: 1
  records: QuarantineRecord[]
}

export interface RestoreOptions {
  /** Destination path override (defaults to originalPath). */
  destinationPath?: string
  /** Required to restore a file whose signature still matches on rescan. */
  overrideSignature?: boolean
  restoredBy?: string
  reason?: string
  /** Optional rescan callback returning the matched signature or null if clean. */
  rescan?: (bytes: Uint8Array) => Promise<string | null> | string | null
}

export interface DeleteOptions {
  deletedBy?: string
  reason?: string
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code
}

function sameFile(a: fs.Stats, b: fs.Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino
}

/** The vault version a raw on-disk `.quar` blob is framed with, or null for an unframed blob. */
function vaultVersion(bytes: Uint8Array): number | null {
  if (bytes.byteLength < VAULT_HEADER_BYTES)
    return null
  for (let i = 0; i < VAULT_PREFIX.length; i++) {
    if (bytes[i] !== VAULT_PREFIX[i])
      return null
  }
  const version = bytes[VAULT_PREFIX.length]!
  return version === VAULT_V1 || version === VAULT_V2 ? version : null
}

function vaultCipher(id: string, nonce: Uint8Array, decrypt: boolean): crypto.Cipheriv | crypto.Decipheriv {
  const key = crypto.createHash('sha256').update(`guardian-quarantine-v2:${id}`, 'utf8').digest()
  return decrypt
    ? crypto.createDecipheriv('aes-256-ctr', key, nonce)
    : crypto.createCipheriv('aes-256-ctr', key, nonce)
}

/** The version 1 scrambler, kept to read blobs it wrote; `offset` is a multiple of 32. */
function xorVaultV1(data: Uint8Array, nonce: Uint8Array, id: string, offset: number): Uint8Array {
  const out = new Uint8Array(data.byteLength)
  const idBytes = Buffer.from(`guardian-quarantine-v1:${id}`, 'utf8')
  const counter = new Uint8Array(4)
  const counterView = new DataView(counter.buffer)
  for (let at = 0, blockIdx = offset / 32; at < data.byteLength; at += 32, blockIdx++) {
    counterView.setUint32(0, blockIdx, false)
    const keystream = crypto.createHash('sha256').update(idBytes).update(nonce).update(counter).digest()
    const chunkLen = Math.min(32, data.byteLength - at)
    for (let j = 0; j < chunkLen; j++)
      out[at + j] = data[at + j]! ^ keystream[j]!
  }
  return out
}

/** Read from `fd` until it is full or the file ends; returns how many bytes were read. */
function readFully(fd: number, buffer: Uint8Array, position: number | null): number {
  let filled = 0
  while (filled < buffer.byteLength) {
    const n = fs.readSync(fd, buffer, filled, buffer.byteLength - filled, position === null ? null : position + filled)
    if (n === 0)
      break
    filled += n
  }
  return filled
}

/**
 * Write all of `bytes` to `fd`. One write may take only part of them, as when the disk is nearly
 * full, and says so only in its return value; the next write then fails with the reason.
 */
export function writeFully(fd: number, bytes: Uint8Array, write: (fd: number, bytes: Uint8Array, offset: number) => number = fs.writeSync): void {
  let written = 0
  while (written < bytes.byteLength) {
    const n = write(fd, bytes, written)
    if (n <= 0)
      throw new Error('The disk accepted no more data')
    written += n
  }
}

/**
 * Copy the open file `sourceFd` into a new vault blob at `blobPath`, a chunk at a time, and
 * return its size and the SHA-256 of what was read. Only a chunk is held in memory.
 */
function writeVaultBlob(sourceFd: number, blobPath: string, id: string): { size: number, sha256: string } {
  const nonce = crypto.randomBytes(VAULT_NONCE_BYTES)
  const cipher = vaultCipher(id, nonce, false)
  const hasher = new Bun.CryptoHasher('sha256')
  const out = fs.openSync(blobPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600)
  let size = 0
  try {
    writeFully(out, Uint8Array.from([...VAULT_PREFIX, VAULT_V2]))
    writeFully(out, nonce)
    const chunk = new Uint8Array(VAULT_CHUNK_BYTES)
    for (;;) {
      const n = readFully(sourceFd, chunk, null)
      if (n === 0)
        break
      const plain = chunk.subarray(0, n)
      hasher.update(plain)
      writeFully(out, cipher.update(plain))
      size += n
      if (n < chunk.byteLength)
        break
    }
    writeFully(out, cipher.final())
    fs.fsyncSync(out)
  }
  finally {
    fs.closeSync(out)
  }
  return { size, sha256: hasher.digest('hex') }
}

/**
 * Read a vault blob back, handing each chunk of the original bytes to `sink` in order, and
 * return the SHA-256 of all of them. Reads every version, and unframed blobs as they are. A
 * chunk is valid only during the call: the sink copies what it keeps.
 */
function readVaultBlob(blobPath: string, id: string, sink: (chunk: Uint8Array) => void): string {
  const hasher = new Bun.CryptoHasher('sha256')
  const emit = (chunk: Uint8Array) => {
    if (chunk.byteLength === 0)
      return
    hasher.update(chunk)
    sink(chunk)
  }
  const fd = fs.openSync(blobPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
  try {
    const header = new Uint8Array(VAULT_HEADER_BYTES)
    const headerBytes = readFully(fd, header, 0)
    const version = vaultVersion(header.subarray(0, headerBytes))
    const nonce = header.slice(VAULT_MAGIC_BYTES, VAULT_HEADER_BYTES)
    const cipher = version === VAULT_V2 ? vaultCipher(id, nonce, true) : null
    let position = version === null ? 0 : VAULT_HEADER_BYTES
    let plainOffset = 0
    const chunk = new Uint8Array(VAULT_CHUNK_BYTES)
    for (;;) {
      const n = readFully(fd, chunk, position)
      if (n === 0)
        break
      const body = chunk.subarray(0, n)
      if (version === VAULT_V2)
        emit(cipher!.update(body))
      else if (version === VAULT_V1)
        emit(xorVaultV1(body, nonce, id, plainOffset))
      else
        emit(body)
      position += n
      plainOffset += n
      if (n < chunk.byteLength)
        break
    }
    if (cipher)
      emit(cipher.final())
  }
  finally {
    fs.closeSync(fd)
  }
  return hasher.digest('hex')
}

export class QuarantineStore {
  readonly rootDir: string
  private readonly blobsDir: string
  private readonly indexPath: string
  private readonly lockPath: string

  constructor(rootDir: string) {
    this.rootDir = path.resolve(rootDir)
    this.blobsDir = path.join(this.rootDir, 'blobs')
    this.indexPath = path.join(this.rootDir, 'index.json')
    this.lockPath = path.join(this.rootDir, 'index.lock')
  }

  private ensureDirs(): void {
    fs.mkdirSync(this.blobsDir, { recursive: true, mode: 0o700 })
  }

  private readIndex(): QuarantineIndexFile {
    let raw: string
    try {
      raw = fs.readFileSync(this.indexPath, 'utf8')
    }
    catch (error) {
      if (errorCode(error) === 'ENOENT')
        return { version: 1, records: [] }
      throw error
    }
    // A corrupt index throws rather than reading as empty: the next write would drop every record.
    const parsed = JSON.parse(raw) as Partial<QuarantineIndexFile>
    return {
      version: 1,
      records: Array.isArray(parsed.records) ? parsed.records : [],
    }
  }

  private writeIndex(index: QuarantineIndexFile): void {
    this.ensureDirs()
    const tmp = `${this.indexPath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
    const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
    try {
      fs.writeFileSync(fd, `${JSON.stringify(index, null, 2)}\n`)
      fs.fsyncSync(fd)
    }
    catch (error) {
      fs.closeSync(fd)
      fs.rmSync(tmp, { force: true })
      throw error
    }
    fs.closeSync(fd)
    fs.renameSync(tmp, this.indexPath)
  }

  /**
   * Run `fn` holding the index lock. It is synchronous on purpose: in one process nothing else
   * can run while it holds the lock, so callers never wait on themselves.
   */
  private withIndexLock<T>(fn: () => T): T {
    this.ensureDirs()
    const deadline = Date.now() + LOCK_WAIT_MS
    let release: () => void
    for (let delay = 5; ; delay = Math.min(delay * 2, 100)) {
      try {
        release = acquireLock(this.lockPath, 'Another quarantine update')
        break
      }
      catch (error) {
        if (!(error instanceof FeedError && error.code === 'locked') || Date.now() >= deadline)
          throw error
        sleepSync(delay)
      }
    }
    try {
      return fn()
    }
    finally {
      release()
    }
  }

  /** List all quarantine records, optionally filtered by state. */
  list(state?: QuarantineState): QuarantineRecord[] {
    const { records } = this.readIndex()
    return state ? records.filter(r => r.state === state) : records
  }

  /** Look up a single record by ID. */
  get(id: string): QuarantineRecord | null {
    return this.readIndex().records.find(r => r.id === id) ?? null
  }

  /** Move a detected file into quarantine, stripping execute bits and recording its original mode. */
  quarantineFile(
    filePath: string,
    meta: { signature: string, source: DetectionSource, severity: Severity },
  ): QuarantineRecord {
    const resolved = path.resolve(filePath)
    const parentDir = fs.realpathSync(path.dirname(resolved))
    const original = path.join(parentDir, path.basename(resolved))
    const parentStat = fs.statSync(parentDir)

    // O_NONBLOCK keeps a FIFO from blocking the open; O_NOFOLLOW refuses a symlink at the path.
    let fd: number
    try {
      fd = fs.openSync(original, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK)
    }
    catch (error) {
      if (errorCode(error) === 'ELOOP')
        throw new Error(`Refusing to quarantine symlink directly: ${original}`)
      throw error
    }
    const id = crypto.randomUUID()
    const storedPath = path.join(this.blobsDir, `${id}.quar`)
    // Scrambled into a temporary blob as it is read, a chunk at a time, so a large file is never
    // held in memory; the blob takes its place under the index lock.
    const tmp = `${storedPath}.tmp`
    let stat: fs.Stats
    let copied: { size: number, sha256: string }
    try {
      this.ensureDirs()
      stat = fs.fstatSync(fd)
      if (!stat.isFile())
        throw new Error(`Not a regular file: ${original}`)
      copied = writeVaultBlob(fd, tmp, id)
    }
    catch (error) {
      fs.rmSync(tmp, { force: true })
      throw error
    }
    finally {
      fs.closeSync(fd)
    }

    const record: QuarantineRecord = {
      id,
      // The path as the caller named it, which scan reports and the server match on. The
      // canonical folder is pinned separately by parentDev and parentIno.
      originalPath: resolved,
      storedPath,
      size: copied.size,
      mode: stat.mode & 0o7777,
      sha256: copied.sha256,
      signature: meta.signature,
      source: meta.source,
      severity: meta.severity,
      state: 'held',
      quarantinedAt: new Date().toISOString(),
      restoredAt: null,
      restoredBy: null,
      restoreOverride: false,
      restoreReason: null,
      deletedAt: null,
      deletedBy: null,
      deleteReason: null,
      uid: stat.uid,
      gid: stat.gid,
      parentDev: parentStat.dev,
      parentIno: parentStat.ino,
    }

    return this.withIndexLock(() => {
      // The blob is framed and scrambled, and 0600: never plain, never executable.
      fs.renameSync(tmp, storedPath)

      const index = this.readIndex()
      index.records.push(record)
      this.writeIndex(index)

      const rollBack = (reason: string): never => {
        const current = this.readIndex()
        this.writeIndex({ version: 1, records: current.records.filter(r => r.id !== id) })
        fs.rmSync(storedPath, { force: true })
        throw new Error(reason)
      }

      // Unlink only the file that was read, in the folder it was read from.
      let now: fs.Stats
      try {
        now = fs.lstatSync(original)
      }
      catch {
        return rollBack(`File disappeared while being quarantined: ${original}`)
      }
      if (!sameFile(now, stat) || fs.realpathSync(path.dirname(resolved)) !== parentDir)
        return rollBack(`File changed while being quarantined; left in place: ${original}`)
      try {
        fs.unlinkSync(original)
      }
      catch (error) {
        return rollBack(`Could not remove ${original}: ${error instanceof Error ? error.message : String(error)}`)
      }
      return record
    })
  }

  /** Verify a held quarantine blob exists and matches its recorded SHA-256 digest. */
  verify(id: string): { ok: boolean, reason?: string } {
    const record = this.get(id)
    if (!record)
      return { ok: false, reason: 'Quarantine record not found' }
    if (record.state !== 'held')
      return { ok: false, reason: `Record is ${record.state}, not held` }
    if (!fs.existsSync(record.storedPath))
      return { ok: false, reason: 'Quarantined blob is missing from disk' }
    if (readVaultBlob(record.storedPath, record.id, () => {}) !== record.sha256)
      return { ok: false, reason: 'SHA-256 mismatch on quarantined blob' }
    return { ok: true }
  }

  /**
   * Restore a quarantined file to its original path (or destinationPath), preserving exact bytes,
   * its owner, and its POSIX mode without setuid or setgid. Refuses to restore if rescan still
   * matches unless overrideSignature is set, and never replaces a file that now exists there.
   */
  async restore(id: string, options: RestoreOptions = {}): Promise<QuarantineRecord> {
    const snapshot = this.get(id)
    if (!snapshot)
      throw new Error(`Quarantine record not found: ${id}`)
    if (snapshot.state !== 'held')
      throw new Error(`Cannot restore quarantine record ${id} in state "${snapshot.state}"`)
    if (!fs.existsSync(snapshot.storedPath))
      throw new Error(`Quarantined blob missing for record ${id}`)

    const integrityFailure = () => new Error(`Integrity failure: quarantined blob SHA-256 mismatch for ${id}`)
    // The override accepts whatever a rescan would say, including that none can be made. A rescan
    // scans the bytes in memory, so only then is the file read back whole; otherwise it is read
    // a chunk at a time straight into the restored file.
    if (options.rescan && !options.overrideSignature) {
      const bytes = new Uint8Array(snapshot.size)
      let filled = 0
      const digest = readVaultBlob(snapshot.storedPath, snapshot.id, (chunk) => {
        if (filled + chunk.byteLength > bytes.byteLength)
          throw integrityFailure()
        bytes.set(chunk, filled)
        filled += chunk.byteLength
      })
      if (filled !== bytes.byteLength || digest !== snapshot.sha256)
        throw integrityFailure()
      const matched = await options.rescan(bytes)
      if (matched)
        throw new Error(`File still matches signature "${matched}". Pass overrideSignature to restore anyway.`)
    }

    const toOriginal = options.destinationPath === undefined
    const requested = path.resolve(options.destinationPath ?? snapshot.originalPath)
    const resolveParent = (): { dir: string, stat: fs.Stats } => {
      let dir: string
      try {
        dir = fs.realpathSync(path.dirname(requested))
      }
      catch {
        throw new Error(`The folder ${path.dirname(requested)} no longer exists; restore to another destination.`)
      }
      const stat = fs.statSync(dir)
      if (!stat.isDirectory())
        throw new Error(`${dir} is not a folder`)
      if (toOriginal) {
        // Records written before the folder identity was kept restore in place only through a
        // path with no symlinks in it, since nothing else shows the folder is still the same one.
        const moved = snapshot.parentDev !== undefined && snapshot.parentIno !== undefined
          ? stat.dev !== snapshot.parentDev || stat.ino !== snapshot.parentIno
          : dir !== path.dirname(requested)
        if (moved)
          throw new Error(`The folder ${path.dirname(requested)} is not the one the file was quarantined from; restore to another destination.`)
      }
      return { dir, stat }
    }
    const parent = resolveParent()
    const target = path.join(parent.dir, path.basename(requested))

    return this.withIndexLock(() => {
      const index = this.readIndex()
      const record = index.records.find(r => r.id === id)
      if (!record || record.state !== 'held' || record.storedPath !== snapshot.storedPath)
        throw new Error(`Quarantine record ${id} changed during restore; try again`)

      const again = resolveParent()
      if (again.dir !== parent.dir || !sameFile(again.stat, parent.stat))
        throw new Error(`The folder ${parent.dir} changed during restore; try again`)

      const tmp = path.join(parent.dir, `.${path.basename(target)}.guardian-restore-${crypto.randomBytes(8).toString('hex')}`)
      const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600)
      try {
        try {
          // Written from the blob again, and checked as it is, so what lands is what was held.
          if (readVaultBlob(record.storedPath, record.id, chunk => writeFully(fd, chunk)) !== record.sha256)
            throw integrityFailure()
          if (process.getuid?.() === 0 && record.uid !== undefined && record.gid !== undefined)
            fs.fchownSync(fd, record.uid, record.gid)
          fs.fchmodSync(fd, record.mode & 0o1777)
          fs.fsyncSync(fd)
        }
        finally {
          fs.closeSync(fd)
        }
        // link() fails with EEXIST instead of replacing whatever is at the target now.
        try {
          fs.linkSync(tmp, target)
        }
        catch (error) {
          if (errorCode(error) === 'EEXIST')
            throw new Error(`Something now exists at ${target}; move it or restore to another destination.`)
          throw error
        }
      }
      finally {
        fs.rmSync(tmp, { force: true })
      }

      record.state = 'restored'
      record.restoredAt = new Date().toISOString()
      record.restoredBy = options.restoredBy ?? 'local-operator'
      record.restoreOverride = Boolean(options.overrideSignature)
      record.restoreReason = options.reason ?? null
      this.writeIndex(index)
      fs.rmSync(record.storedPath, { force: true })
      return record
    })
  }

  /** Permanently delete a quarantined payload from disk. */
  remove(id: string, options: DeleteOptions = {}): QuarantineRecord {
    return this.withIndexLock(() => {
      const index = this.readIndex()
      const record = index.records.find(r => r.id === id)
      if (!record)
        throw new Error(`Quarantine record not found: ${id}`)
      if (record.state === 'deleted')
        return record

      record.state = 'deleted'
      record.deletedAt = new Date().toISOString()
      record.deletedBy = options.deletedBy ?? 'local-operator'
      record.deleteReason = options.reason ?? null
      this.writeIndex(index)
      fs.rmSync(record.storedPath, { force: true })
      return record
    })
  }

  /**
   * Prune expired quarantine metadata records (and expired `held` blobs when `includeHeld` is
   * set). `.quar` files no record names are counted, and deleted only with `includeOrphans`:
   * one written by this store is a spare copy left by a crash before its record was saved, but
   * one left by an older agent can be the only copy of the user's file.
   */
  prune(options: { olderThanDays?: number, includeHeld?: boolean, includeOrphans?: boolean, nowMs?: number } = {}): {
    prunedRecords: number
    prunedHeldBlobs: number
    orphanBlobs: number
    prunedOrphanBlobs: number
    remainingRecords: number
  } {
    const nowMs = options.nowMs ?? Date.now()
    const days = Math.max(0, options.olderThanDays ?? 30)
    const cutoffMs = nowMs - days * 86_400_000
    const includeHeld = options.includeHeld === true

    return this.withIndexLock(() => {
      const index = this.readIndex()
      const kept: QuarantineRecord[] = []
      const dropped: QuarantineRecord[] = []
      let prunedHeldBlobs = 0

      for (const rec of index.records) {
        const refTime = rec.state === 'restored'
          ? (rec.restoredAt ?? rec.quarantinedAt)
          : rec.state === 'deleted'
            ? (rec.deletedAt ?? rec.quarantinedAt)
            : rec.quarantinedAt
        const ts = Date.parse(refTime)
        const expired = Number.isFinite(ts) && ts <= cutoffMs

        if (expired && (rec.state !== 'held' || includeHeld)) {
          dropped.push(rec)
          if (rec.state === 'held')
            prunedHeldBlobs++
        }
        else {
          kept.push(rec)
        }
      }

      if (dropped.length > 0) {
        this.writeIndex({ version: 1, records: kept })
        for (const rec of dropped)
          fs.rmSync(rec.storedPath, { force: true })
      }

      let orphanBlobs = 0
      let prunedOrphanBlobs = 0
      if (fs.existsSync(this.blobsDir)) {
        const referenced = new Set(kept.map(r => path.resolve(r.storedPath)))
        for (const name of fs.readdirSync(this.blobsDir)) {
          if (!name.endsWith('.quar'))
            continue
          const full = path.resolve(path.join(this.blobsDir, name))
          if (referenced.has(full))
            continue
          orphanBlobs++
          if (options.includeOrphans === true) {
            fs.rmSync(full, { force: true })
            prunedOrphanBlobs++
          }
        }
      }

      return {
        prunedRecords: dropped.length,
        prunedHeldBlobs,
        orphanBlobs,
        prunedOrphanBlobs,
        remainingRecords: kept.length,
      }
    })
  }
}
