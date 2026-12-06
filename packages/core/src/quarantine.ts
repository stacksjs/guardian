/**
 * Local host quarantine store: moves detected files out of reach with non-executable permissions,
 * persists an atomic metadata index, and supports audited restore (preserving bytes and POSIX mode)
 * and permanent deletion.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { DetectionSource, Severity } from './report'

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

function sha256Hex(bytes: Uint8Array): string {
  return new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
}

export class QuarantineStore {
  readonly rootDir: string
  private readonly blobsDir: string
  private readonly indexPath: string

  constructor(rootDir: string) {
    this.rootDir = path.resolve(rootDir)
    this.blobsDir = path.join(this.rootDir, 'blobs')
    this.indexPath = path.join(this.rootDir, 'index.json')
  }

  private ensureDirs(): void {
    fs.mkdirSync(this.blobsDir, { recursive: true, mode: 0o700 })
  }

  private readIndex(): QuarantineIndexFile {
    if (!fs.existsSync(this.indexPath))
      return { version: 1, records: [] }
    const raw = fs.readFileSync(this.indexPath, 'utf8')
    const parsed = JSON.parse(raw) as Partial<QuarantineIndexFile>
    return {
      version: 1,
      records: Array.isArray(parsed.records) ? parsed.records : [],
    }
  }

  private writeIndex(index: QuarantineIndexFile): void {
    this.ensureDirs()
    const tmp = `${this.indexPath}.${process.pid}.${Date.now()}.tmp`
    fs.writeFileSync(tmp, `${JSON.stringify(index, null, 2)}\n`, { mode: 0o600 })
    fs.renameSync(tmp, this.indexPath)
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
    this.ensureDirs()
    const resolved = path.resolve(filePath)
    const stat = fs.lstatSync(resolved)
    if (stat.isSymbolicLink())
      throw new Error(`Refusing to quarantine symlink directly: ${resolved}`)
    if (!stat.isFile())
      throw new Error(`Not a regular file: ${resolved}`)

    const bytes = new Uint8Array(fs.readFileSync(resolved))
    const digest = sha256Hex(bytes)
    const id = crypto.randomUUID()
    const storedPath = path.join(this.blobsDir, `${id}.quar`)

    // Write payload atomically with 0600 permissions (never executable), then remove original.
    const tmp = `${storedPath}.tmp`
    fs.writeFileSync(tmp, bytes, { mode: 0o600 })
    fs.renameSync(tmp, storedPath)
    fs.chmodSync(storedPath, 0o600)
    fs.unlinkSync(resolved)

    const record: QuarantineRecord = {
      id,
      originalPath: resolved,
      storedPath,
      size: bytes.byteLength,
      mode: stat.mode & 0o7777,
      sha256: digest,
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
    }

    const index = this.readIndex()
    index.records.push(record)
    this.writeIndex(index)
    return record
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
    const bytes = new Uint8Array(fs.readFileSync(record.storedPath))
    if (sha256Hex(bytes) !== record.sha256)
      return { ok: false, reason: 'SHA-256 mismatch on quarantined blob' }
    return { ok: true }
  }

  /**
   * Restore a quarantined file to its original path (or destinationPath), preserving exact bytes
   * and original POSIX mode. Refuses to restore if rescan still matches unless overrideSignature is set.
   */
  async restore(id: string, options: RestoreOptions = {}): Promise<QuarantineRecord> {
    const index = this.readIndex()
    const record = index.records.find(r => r.id === id)
    if (!record)
      throw new Error(`Quarantine record not found: ${id}`)
    if (record.state !== 'held')
      throw new Error(`Cannot restore quarantine record ${id} in state "${record.state}"`)
    if (!fs.existsSync(record.storedPath))
      throw new Error(`Quarantined blob missing for record ${id}`)

    const bytes = new Uint8Array(fs.readFileSync(record.storedPath))
    const digest = sha256Hex(bytes)
    if (digest !== record.sha256)
      throw new Error(`Integrity failure: quarantined blob SHA-256 mismatch for ${id}`)

    if (options.rescan) {
      const matched = await options.rescan(bytes)
      if (matched && !options.overrideSignature)
        throw new Error(`File still matches signature "${matched}". Pass overrideSignature to restore anyway.`)
    }

    const targetPath = path.resolve(options.destinationPath ?? record.originalPath)
    fs.mkdirSync(path.dirname(targetPath), { recursive: true })
    const tmp = `${targetPath}.guardian-restore-${process.pid}.tmp`
    fs.writeFileSync(tmp, bytes)
    fs.chmodSync(tmp, record.mode)
    fs.renameSync(tmp, targetPath)
    fs.unlinkSync(record.storedPath)

    record.state = 'restored'
    record.restoredAt = new Date().toISOString()
    record.restoredBy = options.restoredBy ?? 'local-operator'
    record.restoreOverride = Boolean(options.overrideSignature)
    record.restoreReason = options.reason ?? null
    this.writeIndex(index)
    return record
  }

  /** Permanently delete a quarantined payload from disk. */
  remove(id: string, options: DeleteOptions = {}): QuarantineRecord {
    const index = this.readIndex()
    const record = index.records.find(r => r.id === id)
    if (!record)
      throw new Error(`Quarantine record not found: ${id}`)
    if (record.state === 'deleted')
      return record

    if (fs.existsSync(record.storedPath))
      fs.unlinkSync(record.storedPath)

    record.state = 'deleted'
    record.deletedAt = new Date().toISOString()
    record.deletedBy = options.deletedBy ?? 'local-operator'
    record.deleteReason = options.reason ?? null
    this.writeIndex(index)
    return record
  }
}
