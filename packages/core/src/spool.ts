/**
 * Durable offline report spool queue for `@guardian/core` and `guardian daemon` (#56).
 *
 * Persists scans, host findings, CVE inventories, and WAF event batches under
 * `<dataDir>/spool/` with bounded entry/byte caps and per-entry exponential backoff so
 * telemetry collected during network outages replays cleanly with zero duplicates once
 * connectivity returns.
 */
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { GuardianApiClient } from './api-client'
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
}

export interface SpoolFlushResult {
  flushed: number
  failed: number
  deferred: number
  remaining: number
}

export class ReportSpool {
  readonly spoolDir: string
  private readonly maxEntries: number
  private readonly maxBytes: number
  private readonly baseBackoffMs: number
  private readonly maxBackoffMs: number
  private seq = 0

  constructor(spoolDir: string, options: ReportSpoolOptions = {}) {
    this.spoolDir = path.resolve(spoolDir)
    this.maxEntries = Math.max(1, options.maxEntries ?? 500)
    this.maxBytes = Math.max(16 * 1024, options.maxBytes ?? 16 * 1024 * 1024)
    this.baseBackoffMs = Math.max(0, options.baseBackoffMs ?? 5_000)
    this.maxBackoffMs = Math.max(this.baseBackoffMs, options.maxBackoffMs ?? 300_000)
  }

  private ensureDir(): void {
    fs.mkdirSync(this.spoolDir, { recursive: true, mode: 0o700 })
  }

  private listFiles(): string[] {
    if (!fs.existsSync(this.spoolDir))
      return []
    return fs.readdirSync(this.spoolDir)
      .filter(f => f.endsWith('.json'))
      .sort()
  }

  list(): SpoolEntry[] {
    const entries: SpoolEntry[] = []
    for (const file of this.listFiles()) {
      const full = path.join(this.spoolDir, file)
      try {
        const parsed = JSON.parse(fs.readFileSync(full, 'utf8')) as SpoolEntry
        if (parsed && parsed.id && parsed.payload)
          entries.push(parsed)
      }
      catch {
        // Ignore corrupt partial files
      }
    }
    return entries
  }

  stats(): { pending: number, bytes: number } {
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
    return { pending: files.length, bytes }
  }

  enqueue(payload: SpoolPayload, idempotencyKey?: string, nowMs = Date.now()): SpoolEntry {
    this.ensureDir()
    const key = idempotencyKey
      ?? crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex').slice(0, 32)

    // Deduplicate already-spooled identical batch before creating a new entry.
    for (const existing of this.list()) {
      if (existing.idempotencyKey === key)
        return existing
    }

    this.seq++
    const stamp = String(nowMs).padStart(15, '0')
    const seqStr = String(this.seq).padStart(4, '0')
    const id = `${stamp}-${seqStr}-${crypto.randomUUID().slice(0, 8)}`
    const entry: SpoolEntry = {
      id,
      idempotencyKey: key,
      createdAt: new Date(nowMs).toISOString(),
      attempts: 0,
      nextAttemptAtMs: nowMs,
      payload,
    }

    this.writeEntry(entry)
    this.enforceBounds()
    return entry
  }

  private entryPath(id: string): string {
    return path.join(this.spoolDir, `${id}.json`)
  }

  private writeEntry(entry: SpoolEntry): void {
    this.ensureDir()
    const dest = this.entryPath(entry.id)
    const tmp = `${dest}.${process.pid}.tmp`
    fs.writeFileSync(tmp, `${JSON.stringify(entry)}\n`, { mode: 0o600 })
    fs.renameSync(tmp, dest)
  }

  private enforceBounds(): void {
    const files = this.listFiles()
    if (files.length === 0)
      return

    let totalBytes = 0
    const sized = files.map((file) => {
      const full = path.join(this.spoolDir, file)
      const size = fs.existsSync(full) ? fs.statSync(full).size : 0
      totalBytes += size
      return { full, size }
    })

    while (sized.length > this.maxEntries || (sized.length > 1 && totalBytes > this.maxBytes)) {
      const oldest = sized.shift()!
      totalBytes -= oldest.size
      if (fs.existsSync(oldest.full))
        fs.unlinkSync(oldest.full)
    }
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

    for (const entry of entries) {
      if (entry.nextAttemptAtMs > nowMs) {
        deferred++
        continue
      }

      try {
        if (entry.payload.kind === 'scans')
          await api.ingestScans(entry.payload.scans)
        else if (entry.payload.kind === 'findings')
          await api.ingestFindings(entry.payload.findings, entry.payload.coverage)
        else if (entry.payload.kind === 'cve')
          await api.ingestCve(entry.payload.inventoryRun, entry.payload.exposures)
        else if (entry.payload.kind === 'waf')
          await api.ingestWaf(entry.payload.events)

        const file = this.entryPath(entry.id)
        if (fs.existsSync(file))
          fs.unlinkSync(file)
        flushed++
      }
      catch (err) {
        entry.attempts += 1
        entry.lastError = err instanceof Error ? err.message : String(err)
        const backoff = this.baseBackoffMs === 0
          ? 0
          : Math.min(this.maxBackoffMs, this.baseBackoffMs * (2 ** (entry.attempts - 1)))
        entry.nextAttemptAtMs = nowMs + backoff
        this.writeEntry(entry)
        failed++
      }
    }

    return {
      flushed,
      failed,
      deferred,
      remaining: this.listFiles().length,
    }
  }
}
