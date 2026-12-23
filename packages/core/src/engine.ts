/**
 * Unified Guardian engine client.
 *
 * Exposes one interface over three transports so the CLI, desktop agent, and server behave
 * identically regardless of how the engine is hosted:
 *
 * - `in-process`: loads `@zig-utils/anti-virus` via bun:ffi when available, falling back to the
 *   built-in EICAR/archive detector when running without a compiled native library.
 * - `socket`: speaks `zavp/1` or the `clamd` protocol (`zINSTREAM`, `zPING`, `zVERSION`,
 *   `zRELOAD`, `zSTATS`) over a Unix domain socket or TCP endpoint.
 * - `cli`: wraps the `zav` binary (`zav scan --json`, `zav host --json`, `zav audit --json`).
 */
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as path from 'node:path'
import * as zlib from 'node:zlib'
import { type GuardianPolicy, pathExclusions } from './policy'
import {
  type CveAuditReport,
  type DetectionReport,
  type DetectionSource,
  type HostCheckReport,
  type ScanReport,
  type ScanTrigger,
  type Severity,
  createScanReport,
} from './report'
import { GUARDIAN_VERSION } from './version'
import { CVE_INVENTORY_CHECK, ZavToolError, cveAuditReportFromZav, hostCheckReportFromZav, readZavReport, runZav } from './zav-tool'

/** Standard EICAR Anti-Virus Test File string (68 bytes). */
export const EICAR_TEST_STRING = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
export const EICAR_SIGNATURE = 'Eicar-Test-Signature'

export type EngineTransport = 'in-process' | 'socket' | 'cli'

/**
 * What actually scans:
 * - `native`: the zav engine over FFI with a signature database;
 * - `socket`: a clamd-compatible daemon;
 * - `baseline`: only the built-in EICAR test signature, which detects no real malware.
 */
export type EngineCoverage = 'native' | 'socket' | 'baseline'

/** Raised by `open()` when a configured scanner cannot be used and the policy is fail-closed. */
export class EngineUnavailableError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'EngineUnavailableError'
  }
}

export interface EngineClientOptions {
  transport?: EngineTransport
  /**
   * Path to compiled `.zavdb` database for in-process FFI or `zav` CLI. Defaults to
   * `GUARDIAN_ZAV_DB`. Without one, in-process scanning has only the EICAR test signature.
   */
  dbPath?: string
  /**
   * Accept a database with no signature. `zav compile` and `zav update` sign none: a database
   * compiled on this host is trusted as the files it was compiled from were, which only the
   * operator can say. Defaults to `ZAV_ALLOW_UNSIGNED=1`, as zav's own commands read it.
   */
  allowUnsignedDb?: boolean
  /** Enable Potentially Unwanted Application (PUA) signature matches. */
  detectPua?: boolean
  /** Unix socket path (e.g. `/run/zavd/zavd.sock`) for socket transport. */
  socketPath?: string
  /** TCP host/port for socket transport when not using a Unix socket. */
  tcpHost?: string
  tcpPort?: number
  /** Socket timeout in milliseconds. */
  timeoutMs?: number
  /** Path to `zav` binary (defaults to `GUARDIAN_ZAV_BIN` or `zav` on PATH). */
  zavBinary?: string
  /** Optional policy controlling exclusions and size limits. */
  policy?: GuardianPolicy | null
  /** Optional custom FFI module loader (for testing or `@zig-utils/anti-virus` injection). */
  ffiLoader?: () => Promise<ZavFfiModule | null>
}

export interface ZavFfiWatchEvent {
  path: string | null
  outcome?: ScanOutcome
  clean: boolean
  signature: string | null
  containerPath: string | null
  bytes: number
}

export interface ZavFfiWatchOptions {
  paths: string[]
  excludes?: string[]
  detectPua?: boolean
  latencyMs?: number
  debounceMs?: number
  onResult: (event: ZavFfiWatchEvent) => void
}

export interface ZavFfiWatcherHandle {
  stop(): void
}

export interface ZavFfiOpenOptions {
  allowUnsigned?: boolean
  detectPua?: boolean
  maxScanSize?: number
  maxFileSize?: number
}

export interface ZavFfiModule {
  version(): string
  open(dbPath: string, options?: ZavFfiOpenOptions): Promise<ZavFfiEngine> | ZavFfiEngine
}

/** A verdict from an engine module, which may predate `outcome`. */
export type ZavFfiVerdict = Omit<BufferScanVerdict, 'outcome'> & { outcome?: ScanOutcome }

export interface ZavFfiEngine {
  scanBuffer(bytes: Uint8Array): Promise<ZavFfiVerdict> | ZavFfiVerdict
  scanPath?(filePath: string): Promise<ZavFfiVerdict> | ZavFfiVerdict
  reload?(dbPath: string): Promise<void> | void
  watch?(options: ZavFfiWatchOptions): ZavFfiWatcherHandle | null
  close?(): Promise<void> | void
}

/**
 * What a scan concluded. `limited` means a size, depth or time limit stopped it and `error` that
 * it failed: neither is clean, and neither found anything.
 */
export type ScanOutcome = 'clean' | 'infected' | 'limited' | 'error'

/**
 * The outcome of a verdict that may not say: clean, a signature (infected), or neither, which a
 * scan cannot count as clean.
 */
export function verdictOutcome(verdict: { outcome?: ScanOutcome, clean: boolean, signature: string | null }): ScanOutcome {
  return verdict.outcome ?? (verdict.clean ? 'clean' : verdict.signature ? 'infected' : 'error')
}

function withOutcome(verdict: ZavFfiVerdict): BufferScanVerdict {
  const outcome = verdictOutcome(verdict)
  return { ...verdict, outcome, clean: outcome === 'clean' }
}

export interface BufferScanVerdict {
  outcome: ScanOutcome
  /** `outcome === 'clean'`. */
  clean: boolean
  signature: string | null
  source: DetectionSource
  severity: Severity
  containerPath?: string | null
  sha256: string
  bytes: number
}

export interface ScanPathOptions {
  trigger?: ScanTrigger
  exclude?: string[]
  policy?: GuardianPolicy | null
  onProgress?: (progress: { filesScanned: number, bytesScanned: number, currentPath: string }) => void
}

function sha256Hex(bytes: Uint8Array): string {
  return new Bun.CryptoHasher('sha256').update(bytes).digest('hex')
}

function bytesContainAscii(haystack: Uint8Array, needle: string): boolean {
  const target = Buffer.from(needle, 'ascii')
  if (haystack.byteLength < target.byteLength)
    return false
  return Buffer.from(haystack.buffer, haystack.byteOffset, haystack.byteLength).includes(target)
}

/**
 * Inspect ZIP local file headers (store and deflate) for embedded EICAR entries without
 * shelling out. Keeps recursion bounded and enforces a decompression ratio guard.
 */
function inspectZipEntries(
  bytes: Uint8Array,
  maxBytes = 8 * 1024 * 1024,
): Array<{ name: string, data: Uint8Array }> {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const entries: Array<{ name: string, data: Uint8Array }> = []
  let offset = 0
  let totalInflated = 0

  while (offset + 30 <= buf.length) {
    // ZIP local file header signature 0x04034b50
    if (buf.readUInt32LE(offset) !== 0x04034B50)
      break
    const flags = buf.readUInt16LE(offset + 6)
    const method = buf.readUInt16LE(offset + 8)
    let compSize = buf.readUInt32LE(offset + 18)
    const nameLen = buf.readUInt16LE(offset + 26)
    const extraLen = buf.readUInt16LE(offset + 28)
    const nameStart = offset + 30
    const dataStart = nameStart + nameLen + extraLen
    if (dataStart > buf.length)
      break

    const name = buf.subarray(nameStart, nameStart + nameLen).toString('utf8')
    if ((flags & 0x08) !== 0 && compSize === 0) {
      // Data descriptor mode: locate next PK signature
      const nextHeader = buf.indexOf(Buffer.from([0x50, 0x4B, 0x03, 0x04]), dataStart)
      const centralDir = buf.indexOf(Buffer.from([0x50, 0x4B, 0x01, 0x02]), dataStart)
      const endPos = nextHeader !== -1 ? nextHeader : (centralDir !== -1 ? centralDir : buf.length)
      compSize = Math.max(0, endPos - dataStart)
    }
    const dataEnd = Math.min(buf.length, dataStart + compSize)
    const compressed = buf.subarray(dataStart, dataEnd)

    try {
      let inflated: Uint8Array | null = null
      if (method === 0) {
        inflated = new Uint8Array(compressed)
      }
      else if (method === 8) {
        const out = zlib.inflateRawSync(compressed, { maxOutputLength: maxBytes })
        inflated = new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
      }
      if (inflated) {
        totalInflated += inflated.byteLength
        if (totalInflated > maxBytes)
          break
        entries.push({ name, data: inflated })
      }
    }
    catch {
      // Malformed compressed stream: stop extracting this entry safely.
    }

    offset = dataEnd
    if ((flags & 0x08) !== 0 && offset + 12 <= buf.length) {
      if (buf.readUInt32LE(offset) === 0x08074B50)
        offset += 16
      else
        offset += 12
    }
  }
  return entries
}

/**
 * Built-in baseline buffer scanner (EICAR plain, gzip-wrapped, and zip-wrapped) used both by
 * the in-process fallback when `@zig-utils/anti-virus` is not installed yet and by local mock daemons.
 */
export function scanBufferBaseline(bytes: Uint8Array): BufferScanVerdict {
  const digest = sha256Hex(bytes)
  if (bytesContainAscii(bytes, EICAR_TEST_STRING)) {
    return {
      outcome: 'infected',
      clean: false,
      signature: EICAR_SIGNATURE,
      source: 'clamav',
      severity: 'high',
      containerPath: null,
      sha256: digest,
      bytes: bytes.byteLength,
    }
  }

  // Gzip container (1f 8b)
  if (bytes.byteLength >= 10 && bytes[0] === 0x1F && bytes[1] === 0x8B) {
    try {
      const gunzipped = zlib.gunzipSync(bytes, { maxOutputLength: 8 * 1024 * 1024 })
      if (bytesContainAscii(new Uint8Array(gunzipped.buffer, gunzipped.byteOffset, gunzipped.byteLength), EICAR_TEST_STRING)) {
        return {
          outcome: 'infected',
          clean: false,
          signature: EICAR_SIGNATURE,
          source: 'clamav',
          severity: 'high',
          containerPath: 'gzip',
          sha256: digest,
          bytes: bytes.byteLength,
        }
      }
    }
    catch {
      // Ignore invalid gzip stream.
    }
  }

  // ZIP container (PK\x03\x04)
  if (bytes.byteLength >= 30 && bytes[0] === 0x50 && bytes[1] === 0x4B && bytes[2] === 0x03 && bytes[3] === 0x04) {
    for (const entry of inspectZipEntries(bytes)) {
      if (bytesContainAscii(entry.data, EICAR_TEST_STRING)) {
        return {
          outcome: 'infected',
          clean: false,
          signature: EICAR_SIGNATURE,
          source: 'clamav',
          severity: 'high',
          containerPath: entry.name,
          sha256: digest,
          bytes: bytes.byteLength,
        }
      }
    }
  }

  return {
    outcome: 'clean',
    clean: true,
    signature: null,
    source: 'clamav',
    severity: 'info',
    containerPath: null,
    sha256: digest,
    bytes: bytes.byteLength,
  }
}

/** Parse a standard clamd/zavd response line such as `stream: Eicar-Test-Signature FOUND` or `stream: OK`. */
export function parseClamdResponse(raw: string): { clean: boolean, signature: string | null, error?: string } {
  const trimmed = raw.replace(/\0+$/, '').trim()
  if (!trimmed)
    return { clean: false, signature: null, error: 'Empty response from daemon' }
  const colonIdx = trimmed.indexOf(':')
  const body = colonIdx >= 0 ? trimmed.slice(colonIdx + 1).trim() : trimmed
  if (body === 'OK')
    return { clean: true, signature: null }
  if (body.endsWith(' FOUND')) {
    const signature = body.slice(0, -' FOUND'.length).trim()
    return { clean: false, signature: signature || 'Unknown-Signature' }
  }
  if (body.endsWith(' ERROR'))
    return { clean: false, signature: null, error: body }
  return { clean: false, signature: null, error: `Unexpected daemon reply: ${trimmed}` }
}

/** Send a single clamd/zavd command (and optional INSTREAM payload) over Unix socket or TCP. */
export function sendClamdCommand(
  target: { socketPath?: string, tcpHost?: string, tcpPort?: number, timeoutMs?: number },
  command: string,
  streamPayload?: Uint8Array,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const timeoutMs = target.timeoutMs ?? 15_000
    const socket = target.socketPath
      ? net.createConnection({ path: target.socketPath })
      : net.createConnection({ host: target.tcpHost ?? '127.0.0.1', port: target.tcpPort ?? 3310 })

    const chunks: Buffer[] = []
    let settled = false

    const finish = (err: Error | null, value?: string) => {
      if (settled)
        return
      settled = true
      socket.destroy()
      if (err)
        reject(err)
      else
        resolve(value ?? '')
    }

    socket.setTimeout(timeoutMs, () => finish(new Error(`Daemon timed out after ${timeoutMs}ms`)))
    socket.on('error', err => finish(err))
    socket.on('data', chunk => chunks.push(Buffer.from(chunk)))
    socket.on('end', () => finish(null, Buffer.concat(chunks).toString('utf8')))

    socket.on('connect', () => {
      socket.write(Buffer.from(`z${command}\0`, 'utf8'))
      if (streamPayload !== undefined) {
        const CHUNK_SIZE = 64 * 1024
        for (let offset = 0; offset < streamPayload.byteLength; offset += CHUNK_SIZE) {
          const slice = streamPayload.subarray(offset, Math.min(offset + CHUNK_SIZE, streamPayload.byteLength))
          const header = Buffer.allocUnsafe(4)
          header.writeUInt32BE(slice.byteLength, 0)
          socket.write(header)
          socket.write(slice)
        }
        const eof = Buffer.alloc(4, 0)
        socket.write(eof)
      }
    })
  })
}

/** Dynamically attempt to load `@zig-utils/anti-virus` when installed in the environment. */
interface NativeAntiVirusResult {
  verdict: 'clean' | 'infected' | 'limited' | 'error'
  signature: string | null
  offset: number
  bytesScanned: number
  containerPath: string | null
  limitEvent: number
}

interface NativeAntiVirusQueue {
  watch(options: {
    paths: string[]
    excludes?: string[]
    detectPua?: boolean
    latencyMs?: number
    debounceMs?: number
    onResult: (result: NativeAntiVirusResult & { path: string | null }) => void
  }): { stop(): void }
  close(): void
}

interface NativeAntiVirusEngine {
  scanBuffer(bytes: Uint8Array, options?: { detectPua?: boolean }): NativeAntiVirusResult
  scanFd(fd: number, options?: { detectPua?: boolean }): NativeAntiVirusResult
  scanPath(filePath: string, options?: { detectPua?: boolean }): NativeAntiVirusResult
  reload(dbPath: string): void
  queue(threads?: number): NativeAntiVirusQueue
  close(): void
}

/** What `@zig-utils/anti-virus` exports, as far as the engine uses it. */
export interface NativeAntiVirusPackage {
  isAvailable?: () => boolean
  version?: () => number
  openEngine?: (dbPath: string, options?: ZavFfiOpenOptions) => NativeAntiVirusEngine
  open?: ZavFfiModule['open']
}

/**
 * The SHA-256 of the open file `fd`, read a chunk at a time from its start, or '' when the file
 * changed after `before` was taken (its size, modification or change time moved), since the
 * digest would then not be of the bytes that were scanned.
 */
function digestIfUnchanged(fd: number, before: fs.Stats): string {
  const hasher = new Bun.CryptoHasher('sha256')
  const chunk = new Uint8Array(1024 * 1024)
  let position = 0
  try {
    for (;;) {
      const n = fs.readSync(fd, chunk, 0, chunk.byteLength, position)
      if (n === 0)
        break
      hasher.update(chunk.subarray(0, n))
      position += n
    }
    const after = fs.fstatSync(fd)
    const unchanged = after.size === before.size && position === before.size
      && after.mtimeMs === before.mtimeMs && after.ctimeMs === before.ctimeMs
    return unchanged ? hasher.digest('hex') : ''
  }
  catch {
    return ''
  }
}

function formatNumericVersion(encoded: number): string {
  const major = Math.floor(encoded / 10_000)
  const minor = Math.floor((encoded % 10_000) / 100)
  const patch = encoded % 100
  return `${major}.${minor}.${patch}`
}

function adaptNativeModule(loaded: NativeAntiVirusPackage): ZavFfiModule | null {
  if (typeof loaded.openEngine === 'function') {
    if (typeof loaded.isAvailable === 'function' && !loaded.isAvailable())
      return null
    const openEngine = loaded.openEngine
    return {
      // A library that cannot say its version is labelled as unknown, never as some other version.
      version: () => {
        if (typeof loaded.version !== 'function')
          return 'unknown'
        try {
          return formatNumericVersion(loaded.version())
        }
        catch {
          return 'unknown'
        }
      },
      open(dbPath: string, opts?: ZavFfiOpenOptions): ZavFfiEngine {
        const native = openEngine(dbPath, opts)
        let activeQueue: NativeAntiVirusQueue | null = null
        return {
          scanBuffer(bytes: Uint8Array): BufferScanVerdict {
            const res = native.scanBuffer(bytes, opts?.detectPua ? { detectPua: true } : undefined)
            return {
              outcome: res.verdict,
              clean: res.verdict === 'clean',
              signature: res.signature,
              source: 'clamav',
              severity: res.verdict === 'infected' ? 'high' : 'info',
              containerPath: res.containerPath,
              sha256: sha256Hex(bytes),
              bytes: bytes.byteLength,
            }
          },
          scanPath(filePath: string): BufferScanVerdict {
            const scanOptions = opts?.detectPua ? { detectPua: true } : undefined
            // The engine reads the file itself. Only a detection needs a digest, so a clean
            // file is read once; an infected one is hashed through the same open file the engine
            // scanned, and the digest is kept only if the file did not change in between.
            let res: NativeAntiVirusResult
            let digest = ''
            const fd = fs.openSync(filePath, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK)
            try {
              const before = fs.fstatSync(fd)
              res = native.scanFd(fd, scanOptions)
              if (res.verdict === 'infected')
                digest = digestIfUnchanged(fd, before)
            }
            finally {
              fs.closeSync(fd)
            }
            return {
              outcome: res.verdict,
              clean: res.verdict === 'clean',
              signature: res.signature,
              source: 'clamav',
              severity: res.verdict === 'infected' ? 'high' : 'info',
              containerPath: res.containerPath,
              sha256: digest,
              bytes: res.bytesScanned,
            }
          },
          reload(nextDbPath: string): void {
            native.reload(nextDbPath)
          },
          watch(watchOpts: ZavFfiWatchOptions): ZavFfiWatcherHandle | null {
            if (process.platform !== 'darwin')
              return null
            if (!activeQueue)
              activeQueue = native.queue(2)
            const watcher = activeQueue.watch({
              paths: watchOpts.paths,
              excludes: watchOpts.excludes,
              detectPua: watchOpts.detectPua,
              latencyMs: watchOpts.latencyMs,
              debounceMs: watchOpts.debounceMs,
              onResult(res) {
                watchOpts.onResult({
                  path: res.path,
                  outcome: res.verdict,
                  clean: res.verdict === 'clean',
                  signature: res.signature,
                  containerPath: res.containerPath,
                  bytes: res.bytesScanned,
                })
              },
            })
            return {
              stop() {
                watcher.stop()
              },
            }
          },
          close(): void {
            if (activeQueue) {
              activeQueue.close()
              activeQueue = null
            }
            native.close()
          },
        }
      },
    }
  }
  if (typeof loaded.open === 'function')
    return loaded as unknown as ZavFfiModule
  return null
}

/** Whether this code runs from a `bun build --compile` executable rather than from source. */
export function isCompiledExecutable(modulePath: string = import.meta.path): boolean {
  return modulePath.startsWith('/$bunfs/') || /^[A-Z]:\\~BUN\\/i.test(modulePath)
}

export interface ZavFfiLoadOptions {
  /**
   * Also try `GUARDIAN_ZAV_FFI_MODULE` and sibling zig-anti-virus checkouts. Both run code from
   * outside the program, so they are for development only: off in a compiled executable, which
   * may hold Full Disk Access, and on when running from source.
   */
  allowDevelopmentSources?: boolean
}

let builtInEngine: NativeAntiVirusPackage | null = null

/**
 * Use this engine module, and no other. A compiled executable cannot import a package by name at
 * run time, so its build compiles the module in and registers it before the program starts
 * (scripts/native-engine.ts). Null forgets it.
 */
export function registerNativeEngine(engine: NativeAntiVirusPackage | null): void {
  builtInEngine = engine
}

/**
 * Load the registered engine, else `@zig-utils/anti-virus`, and in development also a module named
 * by env or a sibling checkout.
 */
export async function tryLoadZavFfi(options: ZavFfiLoadOptions = {}): Promise<ZavFfiModule | null> {
  if (builtInEngine)
    return adaptNativeModule(builtInEngine)

  const candidates: string[] = ['@zig-utils/anti-virus']
  if (options.allowDevelopmentSources ?? !isCompiledExecutable()) {
    if (process.env.GUARDIAN_ZAV_FFI_MODULE)
      candidates.unshift(process.env.GUARDIAN_ZAV_FFI_MODULE)

    const repoRoot = path.resolve(import.meta.dir, '../../..')
    for (const sibling of [
      path.resolve(repoRoot, '../zig-anti-virus/ts/index.ts'),
      path.resolve(repoRoot, '../../Libraries/zig-anti-virus/ts/index.ts'),
    ]) {
      if (fs.existsSync(sibling))
        candidates.push(sibling)
    }
  }

  for (const spec of candidates) {
    try {
      const loaded = await import(spec) as NativeAntiVirusPackage
      const adapted = adaptNativeModule(loaded)
      if (adapted)
        return adapted
    }
    catch {
      // Try next candidate
    }
  }
  return null
}

/**
 * The regular files under a scan target, and how many places could not be read. The target
 * itself is followed if it is a symlink, since it was named on purpose (`/tmp` on macOS is one);
 * symlinks inside it are not, so a scan cannot be led out of the tree or round a loop.
 */
function collectFiles(targetPath: string, policy?: GuardianPolicy | null, extraExclusions: readonly string[] = []): { files: string[], unreadable: number } {
  const resolved = path.resolve(targetPath)
  let stat: fs.Stats
  try {
    stat = fs.statSync(resolved)
  }
  catch {
    return { files: [], unreadable: 1 }
  }
  const exclusions = pathExclusions(policy, extraExclusions)
  if (stat.isFile())
    return { files: exclusions.excludes(resolved) ? [] : [resolved], unreadable: 0 }
  if (!stat.isDirectory())
    return { files: [], unreadable: 1 }

  const results: string[] = []
  let unreadable = 0
  const stack: string[] = [resolved]
  while (stack.length > 0) {
    const dir = stack.pop()!
    let entries: fs.Dirent[]
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    }
    catch {
      unreadable++
      continue
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name)
      if (entry.isSymbolicLink())
        continue
      if (entry.isDirectory()) {
        // An excluded folder is not entered, rather than walked to exclude each file in it.
        if (!exclusions.prunes(full))
          stack.push(full)
      }
      else if (entry.isFile() && !exclusions.excludes(full)) {
        results.push(full)
      }
    }
  }
  results.sort()
  return { files: results, unreadable }
}

/** `ZAV_DB_UNSIGNED` in zav.h: the database has no signature and unsigned ones were not allowed. */
const ZAV_DB_UNSIGNED = 5

function isUnsignedDatabaseError(err: unknown): boolean {
  return err instanceof Error && (err as Error & { status?: unknown }).status === ZAV_DB_UNSIGNED
}

/** The longest database version the server accepts; a longer one would have the heartbeat refused. */
const MAX_DATABASE_LABEL = 40

/** What identifies the file at `file` as it is now, or null when there is none. */
function fileStamp(file: string): string | null {
  try {
    const stat = fs.statSync(file)
    return `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeMs}`
  }
  catch {
    return null
  }
}

export class EngineClient {
  readonly transport: EngineTransport
  private readonly options: EngineClientOptions
  private ffiEngine: ZavFfiEngine | null = null
  private engineVersionLabel = `guardian-core/${GUARDIAN_VERSION}`
  private unavailableReason: string | null = null
  private refusedUnsigned = false
  /** The database file as it was when the engine last loaded it, or tried to. */
  private databaseStamp: string | null = null
  /** Why the database now on disk is not the one in use, or null when it is. */
  private staleReason: string | null = null

  constructor(options: EngineClientOptions = {}) {
    const envDb = process.env.GUARDIAN_ZAV_DB?.trim()
    this.options = {
      ...options,
      dbPath: options.dbPath ?? (envDb || undefined),
      allowUnsignedDb: options.allowUnsignedDb ?? process.env.ZAV_ALLOW_UNSIGNED === '1',
    }
    this.transport = options.transport
      ?? (options.socketPath || options.tcpPort ? 'socket' : 'in-process')
  }

  /**
   * Open the in-process zav engine on the configured database.
   *
   * A configured database the engine cannot use is never quietly replaced by the EICAR-only
   * baseline. With a fail-closed policy (the default) this throws `EngineUnavailableError`.
   * Otherwise the client scans with the baseline and `coverage()` reports why.
   */
  async open(): Promise<void> {
    if (this.transport !== 'in-process' || this.ffiEngine)
      return
    this.unavailableReason = null
    this.refusedUnsigned = false
    const dbPath = this.options.dbPath
    if (!dbPath)
      return

    const loader = this.options.ffiLoader ?? tryLoadZavFfi
    const mod = await loader()
    if (!mod) {
      this.unavailableReason = 'the native zav engine (@zig-utils/anti-virus) could not be loaded'
    }
    else {
      try {
        // Taken before the open: a file replaced while it loads is loaded again, never missed.
        this.databaseStamp = fileStamp(dbPath)
        this.staleReason = null
        this.ffiEngine = await mod.open(dbPath, {
          allowUnsigned: this.options.allowUnsignedDb ?? false,
          detectPua: this.options.detectPua ?? false,
          maxFileSize: this.options.policy?.limits.maxFileSize,
        })
        this.engineVersionLabel = typeof mod.version === 'function' ? `zav-ffi/${mod.version()}` : 'zav-ffi'
      }
      catch (err) {
        this.refusedUnsigned = isUnsignedDatabaseError(err)
        this.unavailableReason = this.refusedUnsigned
          ? `the signature database ${dbPath} is not signed. One compiled on this host with zav is not: accept it with --allow-unsigned or ZAV_ALLOW_UNSIGNED=1`
          : `the signature database ${dbPath} could not be opened: ${err instanceof Error ? err.message : String(err)}`
      }
    }

    if (this.unavailableReason && (this.options.policy?.failClosed ?? true))
      throw new EngineUnavailableError(`Scanner unavailable: ${this.unavailableReason}. The policy is fail-closed, so nothing was scanned.`)
  }

  /**
   * Load the signature database again if its file was replaced since it was loaded. A long-running
   * agent calls this between scans. When the new file cannot be loaded the engine keeps the one it
   * has, `coverage()` says why, and the load is tried again only once the file changes again.
   */
  async refreshDatabase(): Promise<'unchanged' | 'reloaded' | 'failed'> {
    const dbPath = this.options.dbPath
    if (!this.ffiEngine || !dbPath)
      return 'unchanged'
    const stamp = fileStamp(dbPath)
    if (stamp === this.databaseStamp)
      return this.staleReason ? 'failed' : 'unchanged'
    this.databaseStamp = stamp
    if (stamp === null) {
      this.staleReason = `the signature database ${dbPath} is no longer there, so the one already loaded is still in use`
      return 'failed'
    }
    try {
      await this.reload()
      return 'reloaded'
    }
    catch (err) {
      this.staleReason = `the new signature database ${dbPath} could not be loaded, so the previous one is still in use: ${err instanceof Error ? err.message : String(err)}`
      return 'failed'
    }
  }

  /**
   * What is actually scanning, and, when a configured database could not be used, why. Callers
   * that report health must not call `baseline` healthy: it detects no real malware.
   */
  coverage(): { mode: EngineCoverage, degradedReason: string | null } {
    if (this.transport === 'socket')
      return { mode: 'socket', degradedReason: null }
    if (this.ffiEngine)
      return { mode: 'native', degradedReason: this.staleReason }
    return {
      mode: 'baseline',
      degradedReason: this.unavailableReason
        ?? (this.options.dbPath ? 'the engine has not been opened' : 'no signature database is configured (pass --db or set GUARDIAN_ZAV_DB)'),
    }
  }

  /** The loaded signature database's file name, as the server stores it, or null without one. */
  databaseLabel(): string | null {
    const loaded = this.loadedDatabasePath()
    if (!loaded)
      return null
    const name = path.basename(loaded)
    return name.length > MAX_DATABASE_LABEL ? `${name.slice(0, MAX_DATABASE_LABEL - 3)}...` : name
  }

  /** The signature database the native engine has loaded, or null when it has none loaded. */
  loadedDatabasePath(): string | null {
    return this.ffiEngine && this.options.dbPath ? path.resolve(this.options.dbPath) : null
  }

  /** The database `open()` refused only because it is not signed, or null when it did not. */
  unsignedDatabasePath(): string | null {
    return this.refusedUnsigned && this.options.dbPath ? path.resolve(this.options.dbPath) : null
  }

  /** Whether an in-process native `@zig-utils/anti-virus` FFI engine handle is active. */
  hasNativeFfi(): boolean {
    return this.ffiEngine !== null
  }

  /** Start a native FSEvents watcher (macOS) backed by the active `zav` FFI engine, if supported. */
  startNativeWatch(options: ZavFfiWatchOptions): ZavFfiWatcherHandle | null {
    if (!this.ffiEngine?.watch)
      return null
    return this.ffiEngine.watch(options)
  }

  async close(): Promise<void> {
    if (this.ffiEngine?.close)
      await this.ffiEngine.close()
    this.ffiEngine = null
  }

  async ping(): Promise<boolean> {
    if (this.transport === 'socket') {
      try {
        const reply = await sendClamdCommand(this.options, 'PING')
        return reply.replace(/\0+$/, '').trim() === 'PONG'
      }
      catch {
        return false
      }
    }
    return true
  }

  async version(): Promise<string> {
    if (this.transport === 'socket') {
      const reply = await sendClamdCommand(this.options, 'VERSION')
      return reply.replace(/\0+$/, '').trim()
    }
    return this.engineVersionLabel
  }

  async reload(dbPath?: string): Promise<string> {
    if (this.transport === 'socket') {
      const reply = await sendClamdCommand(this.options, 'RELOAD')
      return reply.replace(/\0+$/, '').trim()
    }
    const next = dbPath ?? this.options.dbPath
    if (this.ffiEngine?.reload && next) {
      const stamp = fileStamp(next)
      await this.ffiEngine.reload(next)
      if (next === this.options.dbPath)
        this.databaseStamp = stamp
      this.staleReason = null
      return 'RELOADING'
    }
    return 'RELOADED'
  }

  /**
   * The rescan a restore needs: the matching signature, or null when the file is clean. Only a
   * real engine can call a file clean, so a clean verdict from the EICAR-only baseline throws
   * `EngineUnavailableError` instead of approving the restore.
   */
  async restoreVerdict(bytes: Uint8Array): Promise<string | null> {
    const verdict = await this.scanBuffer(bytes)
    if (verdict.outcome === 'infected')
      return verdict.signature ?? 'Unknown.Signature'
    if (verdict.outcome !== 'clean')
      throw new Error(`Cannot confirm the file is clean: the scan ${verdict.outcome === 'limited' ? 'stopped at a limit' : 'failed'}. Restore with the signature override to accept the risk.`)
    const { mode, degradedReason } = this.coverage()
    if (mode === 'baseline')
      throw new EngineUnavailableError(`Cannot confirm the file is clean: ${degradedReason}. Restore with the signature override to accept the risk.`)
    return null
  }

  /** Scan an in-memory buffer via FFI, socket INSTREAM, or built-in baseline scanner. */
  async scanBuffer(bytes: Uint8Array): Promise<BufferScanVerdict> {
    const digest = sha256Hex(bytes)

    if (this.transport === 'socket') {
      const raw = await sendClamdCommand(this.options, 'INSTREAM', bytes)
      const parsed = parseClamdResponse(raw)
      if (parsed.error)
        throw new Error(parsed.error)
      return {
        outcome: parsed.clean ? 'clean' : 'infected',
        clean: parsed.clean,
        signature: parsed.signature,
        source: 'clamav',
        severity: parsed.clean ? 'info' : 'high',
        containerPath: null,
        sha256: digest,
        bytes: bytes.byteLength,
      }
    }

    if (this.ffiEngine)
      return withOutcome(await this.ffiEngine.scanBuffer(bytes))

    return scanBufferBaseline(bytes)
  }

  /** Scan a single file on disk. */
  async scanFile(filePath: string): Promise<BufferScanVerdict> {
    const resolved = path.resolve(filePath)
    if (this.transport === 'in-process' && this.ffiEngine?.scanPath)
      return withOutcome(await this.ffiEngine.scanPath(resolved))
    // A Buffer is a Uint8Array: wrapping it in a new one would copy the whole file a second time.
    return this.scanBuffer(fs.readFileSync(resolved))
  }

  /** Recursively scan one or more paths and return a ScanReport matching the P10.02 ingest schema. */
  async scanPaths(targets: readonly string[], opts: ScanPathOptions = {}): Promise<ScanReport> {
    const startedAt = new Date().toISOString()
    const policy = opts.policy !== undefined ? opts.policy : this.options.policy
    const extraExclusions = opts.exclude ?? []
    const maxFileSize = policy?.limits.maxFileSize ?? (100 * 1024 * 1024)

    const allFiles: string[] = []
    let errors = 0
    for (const target of targets) {
      const collected = collectFiles(target, policy, extraExclusions)
      errors += collected.unreadable
      allFiles.push(...collected.files)
    }

    let files = 0
    let totalBytes = 0
    let limited = 0
    const detections: DetectionReport[] = []

    for (const filePath of allFiles) {
      let stat: fs.Stats
      try {
        stat = fs.statSync(filePath)
      }
      catch {
        errors++
        continue
      }

      if (stat.size > maxFileSize) {
        limited++
        continue
      }

      try {
        const verdict = await this.scanFile(filePath)
        if (verdict.outcome === 'limited') {
          limited++
          continue
        }
        if (verdict.outcome === 'error') {
          errors++
          continue
        }
        files++
        totalBytes += verdict.bytes
        opts.onProgress?.({ filesScanned: files, bytesScanned: totalBytes, currentPath: filePath })
        if (verdict.outcome === 'infected') {
          detections.push({
            path: filePath,
            containerPath: verdict.containerPath ?? null,
            signature: verdict.signature ?? 'Unknown.Signature',
            source: verdict.source,
            severity: verdict.severity,
            sha256: verdict.sha256,
            action: 'reported',
          })
        }
      }
      catch {
        errors++
      }
    }

    let engineVersion: string | null = this.engineVersionLabel
    try {
      engineVersion = await this.version()
    }
    catch {
      // Keep default version label if socket version probe fails.
    }

    return createScanReport({
      target: targets.join(', '),
      trigger: opts.trigger ?? 'manual',
      startedAt,
      finishedAt: new Date().toISOString(),
      files,
      bytes: totalBytes,
      limited,
      errors,
      engineVersion,
      databaseVersion: this.options.dbPath ? path.basename(this.options.dbPath) : 'builtin',
      detections,
    })
  }

  private zavCommand(): string {
    return this.options.zavBinary ?? process.env.GUARDIAN_ZAV_BIN ?? 'zav'
  }

  /**
   * Run zav's host checks (`zav host --json`). Throws `ZavToolError` when zav is missing, fails,
   * times out or prints something other than a host report: a check that did not run is never
   * reported as a clean host.
   */
  async runHostChecks(options: { deep?: boolean, timeoutMs?: number } = {}): Promise<HostCheckReport> {
    const argv = [this.zavCommand(), 'host', '--json']
    if (options.deep)
      argv.push('--deep')
    const run = await runZav(argv, { timeoutMs: options.timeoutMs })
    return hostCheckReportFromZav(readZavReport(run, 'host'))
  }

  /**
   * Audit installed software (OS packages, Homebrew, pantry, apps) against the CVE index, with
   * zav's `vulnerability.packages` host check. Throws `ZavToolError` on the same terms as
   * `runHostChecks`, and when the check could not run, as without an index: an audit that
   * looked at nothing is not a clean audit.
   */
  async runCveAudit(options: { cveIndexPath?: string, cveKeyHex?: string, timeoutMs?: number } = {}): Promise<CveAuditReport> {
    const argv = [this.zavCommand(), 'host', '--json', '--check', CVE_INVENTORY_CHECK]
    if (options.cveIndexPath)
      argv.push('--cve-index', options.cveIndexPath)
    if (options.cveKeyHex)
      argv.push('--cve-key', options.cveKeyHex)
    const run = await runZav(argv, { timeoutMs: options.timeoutMs })
    const report = readZavReport(run, 'audit')
    const skipped = report.skipped.find(s => s.check === CVE_INVENTORY_CHECK)
    if (skipped || !report.checks.includes(CVE_INVENTORY_CHECK))
      throw new ZavToolError(`the CVE audit did not run: ${skipped?.reason ?? 'zav has no installed-software check on this platform'}`, 'failed')
    return cveAuditReportFromZav(report)
  }
}
