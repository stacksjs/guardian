/**
 * Durable offline report spool queue for `@guardian/core` and `guardian daemon` (#56).
 *
 * Persists scans, host findings, CVE inventories, and WAF event batches under
 * `<dataDir>/spool/` with bounded entry/byte caps and per-entry exponential backoff so
 * telemetry collected during network outages replays cleanly with zero duplicates once
 * connectivity returns.
 *
 * A report the server refuses as malformed, oversized or invalid is not retried: it moves to
 * `rejected/` for an operator to read. A report bigger than the whole spool is refused when
 * queued, and reports dropped to keep the spool within its limits are counted in
 * `evicted.json`, so neither loss is silent.
 */
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'
import { type GuardianApiClient, isReportRejected } from './api-client'
import type { CveExposureReport, FindingCoverage, FindingReport, ScanReport, WafEventReport } from './report'

export type SpoolPayload =
  | { kind: 'scans', scans: ScanReport[] }
  | { kind: 'findings', findings: FindingReport[], coverage?: FindingCoverage }
  | { kind: 'cve', inventoryRun: string, exposures: CveExposureReport[] }
  | { kind: 'waf', events: WafEventReport[] }

export interface SpoolEntry {
  id: string
  idempotencyKey: string
  createdAt: string
  attempts: number
  nextAttemptAtMs: number
  lastError?: string
  payload: SpoolPayload
}

export interface ReportSpoolOptions {
  maxEntries?: number
  maxBytes?: number
  baseBackoffMs?: number
  maxBackoffMs?: number
  /** How many rejected reports to keep for reading; the oldest go first. */
  maxRejected?: number
  /** Returns a number in [0, 1), for retry jitter. Tests pass a fixed one. */
  random?: () => number
}

export interface SpoolFlushResult {
  flushed: number
  failed: number
  deferred: number
  remaining: number
  /** Reports the server refused this flush; they moved to `rejected/` and are not retried. */
  rejected: number
}

export interface SpoolStats {
  pending: number
  bytes: number
  /** Reports the server refused, kept in `rejected/`. */
  rejected: number
  /** Reports dropped, oldest first, to keep the spool within its limits. */
  evicted: number
  lastEvictedAt: string | null
}

/** A report too large for the spool even when it is empty. */
export class SpoolEntryTooLargeError extends Error {
  readonly bytes: number
  readonly maxBytes: number

  constructor(bytes: number, maxBytes: number) {
    super(`The report is ${bytes} bytes, more than the spool holds (${maxBytes} bytes), so it was not queued.`)
    this.name = 'SpoolEntryTooLargeError'
    this.bytes = bytes
    this.maxBytes = maxBytes
  }
}

interface EvictionLedger {
  count: number
  lastAt: string | null
}

/** The part of an entry's id, and so its file name, that comes from its idempotency key. */
function keyTag(key: string): string {
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 16)
}

export class ReportSpool {
  readonly spoolDir: string
  readonly rejectedDir: string
  private readonly maxEntries: number
  private readonly maxBytes: number
  private readonly baseBackoffMs: number
  private readonly maxBackoffMs: number
  private readonly maxRejected: number
  private readonly random: () => number
  private seq = 0

  constructor(spoolDir: string, options: ReportSpoolOptions = {}) {
    this.spoolDir = path.resolve(spoolDir)
    this.rejectedDir = path.join(this.spoolDir, 'rejected')
    this.maxEntries = Math.max(1, options.maxEntries ?? 500)
    this.maxBytes = Math.max(16 * 1024, options.maxBytes ?? 16 * 1024 * 1024)
    this.baseBackoffMs = Math.max(0, options.baseBackoffMs ?? 5_000)
    this.maxBackoffMs = Math.max(this.baseBackoffMs, options.maxBackoffMs ?? 300_000)
    this.maxRejected = Math.max(1, options.maxRejected ?? 50)
    this.random = options.random ?? Math.random
  }

  private ensureDir(): void {
    fs.mkdirSync(this.spoolDir, { recursive: true, mode: 0o700 })
  }

  private listFiles(dir = this.spoolDir): string[] {
    if (!fs.existsSync(dir))
      return []
    return fs.readdirSync(dir)
      .filter(f => f.endsWith('.json') && f !== 'evicted.json')
      .sort()
  }

  list(): SpoolEntry[] {
    const entries: SpoolEntry[] = []
    for (const file of this.listFiles()) {
      const entry = this.readEntry(path.join(this.spoolDir, file))
      if (entry)
        entries.push(entry)
    }
    return entries
  }

  /** The reports the server refused, oldest first, each with the server's reason in `lastError`. */
  listRejected(): SpoolEntry[] {
    return this.listFiles(this.rejectedDir)
      .map(file => this.readEntry(path.join(this.rejectedDir, file)))
      .filter((entry): entry is SpoolEntry => entry !== null)
  }

  private readEntry(full: string): SpoolEntry | null {
    try {
      const parsed = JSON.parse(fs.readFileSync(full, 'utf8')) as SpoolEntry
      return parsed && parsed.id && parsed.payload ? parsed : null
    }
    catch {
      // A partial or corrupt file
      return null
    }
  }

  stats(): SpoolStats {
    let bytes = 0
    const files = this.listFiles()
    for (const f of files) {
      try {
        bytes += fs.statSync(path.join(this.spoolDir, f)).size
      }
      catch {
        // File vanished concurrently
      }
    }
    const ledger = this.readLedger()
    return {
      pending: files.length,
      bytes,
      rejected: this.listFiles(this.rejectedDir).length,
      evicted: ledger.count,
      lastEvictedAt: ledger.lastAt,
    }
  }

  /**
   * Queue a report. A report already queued under the same idempotency key is not queued
   * twice: the key is part of the file name, so finding it reads no file. Throws
   * `SpoolEntryTooLargeError` for a report bigger than the spool's byte limit.
   */
  enqueue(payload: SpoolPayload, idempotencyKey?: string, nowMs = Date.now()): SpoolEntry {
    this.ensureDir()
    const key = idempotencyKey
      ?? crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex').slice(0, 32)
    const tag = keyTag(key)

    const existing = this.findQueued(key, tag)
    if (existing)
      return existing

    this.seq++
    const stamp = String(nowMs).padStart(15, '0')
    const seqStr = String(this.seq).padStart(4, '0')
    const entry: SpoolEntry = {
      id: `${stamp}-${seqStr}-${tag}`,
      idempotencyKey: key,
      createdAt: new Date(nowMs).toISOString(),
      attempts: 0,
      nextAttemptAtMs: nowMs,
      payload,
    }

    const bytes = Buffer.byteLength(this.serialize(entry))
    if (bytes > this.maxBytes)
      throw new SpoolEntryTooLargeError(bytes, this.maxBytes)

    this.writeEntry(entry)
    this.enforceBounds(nowMs)
    return entry
  }

  private findQueued(key: string, tag: string): SpoolEntry | null {
    for (const file of this.listFiles()) {
      const id = file.slice(0, -'.json'.length)
      const fileTag = id.split('-')[2] ?? ''
      // Entries queued before keys were part of names carry an 8-character random suffix;
      // only those are read to compare keys.
      if (fileTag === tag || fileTag.length !== tag.length) {
        const entry = this.readEntry(path.join(this.spoolDir, file))
        if (entry?.idempotencyKey === key)
          return entry
      }
    }
    return null
  }

  private entryPath(id: string): string {
    return path.join(this.spoolDir, `${id}.json`)
  }

  private serialize(entry: SpoolEntry): string {
    return `${JSON.stringify(entry)}\n`
  }

  private writeAtomic(dest: string, text: string): void {
    const tmp = `${dest}.${process.pid}.tmp`
    fs.writeFileSync(tmp, text, { mode: 0o600 })
    fs.renameSync(tmp, dest)
  }

  private writeEntry(entry: SpoolEntry): void {
    this.ensureDir()
    this.writeAtomic(this.entryPath(entry.id), this.serialize(entry))
  }

  private ledgerPath(): string {
    return path.join(this.spoolDir, 'evicted.json')
  }

  private readLedger(): EvictionLedger {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.ledgerPath(), 'utf8')) as Partial<EvictionLedger>
      return {
        count: Number.isSafeInteger(parsed.count) && parsed.count! > 0 ? parsed.count! : 0,
        lastAt: typeof parsed.lastAt === 'string' ? parsed.lastAt : null,
      }
    }
    catch {
      return { count: 0, lastAt: null }
    }
  }

  private enforceBounds(nowMs: number): void {
    const files = this.listFiles()
    if (files.length === 0)
      return

    let totalBytes = 0
    const sized = files.map((file) => {
      const full = path.join(this.spoolDir, file)
      let size = 0
      try {
        size = fs.statSync(full).size
      }
      catch {
        // Flushed concurrently
      }
      totalBytes += size
      return { full, size }
    })

    // The newest entry always fits on its own (enqueue refuses one that does not), so this
    // stops with it still queued.
    let evicted = 0
    while (sized.length > this.maxEntries || totalBytes > this.maxBytes) {
      const oldest = sized.shift()!
      totalBytes -= oldest.size
      fs.rmSync(oldest.full, { force: true })
      evicted++
    }
    if (evicted > 0) {
      const ledger = this.readLedger()
      this.writeAtomic(this.ledgerPath(), `${JSON.stringify({ count: ledger.count + evicted, lastAt: new Date(nowMs).toISOString() })}\n`)
    }
  }

  /** Move a refused entry to `rejected/`, keeping only the newest `maxRejected` there. */
  private reject(entry: SpoolEntry): void {
    fs.mkdirSync(this.rejectedDir, { recursive: true, mode: 0o700 })
    this.writeAtomic(path.join(this.rejectedDir, `${entry.id}.json`), this.serialize(entry))
    fs.rmSync(this.entryPath(entry.id), { force: true })
    const kept = this.listFiles(this.rejectedDir)
    for (const file of kept.slice(0, Math.max(0, kept.length - this.maxRejected)))
      fs.rmSync(path.join(this.rejectedDir, file), { force: true })
  }

  /**
   * The wait before retry number `attempts`: doubling from the base delay up to the cap, then
   * spread over its upper half so hosts that went offline together do not retry in step.
   */
  private backoffMs(attempts: number): number {
    if (this.baseBackoffMs === 0)
      return 0
    const ceiling = Math.min(this.maxBackoffMs, this.baseBackoffMs * (2 ** (attempts - 1)))
    return Math.round(ceiling / 2 + this.random() * (ceiling / 2))
  }

  async flush(
    api: GuardianApiClient,
    options: { nowMs?: number } = {},
  ): Promise<SpoolFlushResult> {
    const nowMs = options.nowMs ?? Date.now()
    const entries = this.list()
    let flushed = 0
    let failed = 0
    let deferred = 0
    let rejected = 0

    for (const entry of entries) {
      if (entry.nextAttemptAtMs > nowMs) {
        deferred++
        continue
      }

      // How long the report has waited, rounded up, so a run made after it is never taken for older.
      const heldMs = (options.nowMs ?? Date.now()) - Date.parse(entry.createdAt)
      const ageSeconds = heldMs > 0 ? Math.ceil(heldMs / 1000) : 0
      try {
        if (entry.payload.kind === 'scans')
          await api.ingestScans(entry.payload.scans)
        else if (entry.payload.kind === 'findings')
          await api.ingestFindings(entry.payload.findings, entry.payload.coverage, ageSeconds)
        else if (entry.payload.kind === 'cve')
          await api.ingestCve(entry.payload.inventoryRun, entry.payload.exposures, ageSeconds)
        else if (entry.payload.kind === 'waf')
          await api.ingestWaf(entry.payload.events)

        fs.rmSync(this.entryPath(entry.id), { force: true })
        flushed++
      }
      catch (err) {
        entry.attempts += 1
        entry.lastError = err instanceof Error ? err.message : String(err)
        if (isReportRejected(err)) {
          this.reject(entry)
          rejected++
          continue
        }
        entry.nextAttemptAtMs = nowMs + this.backoffMs(entry.attempts)
        this.writeEntry(entry)
        failed++
      }
    }

    return {
      flushed,
      failed,
      deferred,
      remaining: this.listFiles().length,
      rejected,
    }
  }
}
