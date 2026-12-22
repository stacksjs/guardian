/**
 * Typed HTTP client for the Guardian server host API (P10.02 & P10.13) plus local enrolment
 * state persistence with 0600 permissions.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { GuardianPolicy } from './policy'
import type {
  CveExposureReport,
  FindingCoverage,
  FindingReport,
  HeartbeatReport,
  HostCommand,
  HostPlatform,
  HostRole,
  ScanReport,
  WafEventReport,
} from './report'

export interface FeedKeyInfo {
  keyId: string
  publicKey: string
  algorithm: 'ed25519'
}

export interface EnrolRequest {
  token: string
  name: string
  platform: HostPlatform
  role?: HostRole
  agentVersion?: string
  nodeId?: string
}

export interface EnrolmentResponse {
  hostId: number
  nodeId: string
  credential: string
  feedKey: FeedKeyInfo | null
}

export interface StoredEnrolmentConfig {
  serverUrl: string
  hostId: number
  hostName: string
  nodeId: string
  credential: string
  feedKey: FeedKeyInfo | null
  enrolledAt: string
}

export interface GuardianApiClientOptions {
  baseUrl: string
  credential?: string
  fetchImpl?: typeof fetch
  /**
   * Abort a request that has not answered in full within this many milliseconds (default
   * 30 s). Without it, one connection that never answers stalls the daemon's tick forever.
   */
  timeoutMs?: number
}

export const DEFAULT_API_TIMEOUT_MS = 30_000

export class GuardianApiError extends Error {
  readonly status: number
  readonly body: unknown

  constructor(status: number, message: string, body?: unknown) {
    super(message)
    this.name = 'GuardianApiError'
    this.status = status
    this.body = body
  }
}

/**
 * Whether the server refused a report itself: it was malformed (400), too large (413) or
 * failed validation (422). Sending the same report again cannot succeed, unlike a timeout, an
 * unreachable server, a 5xx, a rate limit or a credential the server does not accept yet.
 */
export function isReportRejected(err: unknown): err is GuardianApiError {
  return err instanceof GuardianApiError && (err.status === 400 || err.status === 413 || err.status === 422)
}

/**
 * Whether the server refused a command's outcome for good: it does not know the command (404),
 * has already closed it (409), or will not take the outcome itself. Sending it again cannot
 * succeed, so the daemon must drop it rather than retry it ahead of every later command.
 */
export function isAckRefused(err: unknown): err is GuardianApiError {
  return isReportRejected(err) || (err instanceof GuardianApiError && (err.status === 404 || err.status === 409))
}

/** Why a server URL was refused for enrolment; `plaintext` is the one an operator may override. */
export class EnrolmentUrlError extends Error {
  constructor(message: string, readonly reason: 'invalid' | 'plaintext') {
    super(message)
    this.name = 'EnrolmentUrlError'
  }
}

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  return host === 'localhost' || host.endsWith('.localhost') || host === '::1' || /^127(?:\.\d{1,3}){3}$/.test(host)
}

/**
 * The server URL a host enrols with, refused unless it is fit to carry the enrolment token and,
 * from then on, the host's credential: https, or http to this machine only, unless the operator
 * chose plaintext with `allowInsecureHttp`. A URL with a user name, password, query or fragment
 * is refused too, since none of them belong in every request the host makes.
 */
export function enrolmentServerUrl(raw: string, options: { allowInsecureHttp?: boolean } = {}): string {
  let url: URL
  try {
    url = new URL(raw.trim())
  }
  catch {
    throw new EnrolmentUrlError(`${raw} is not a URL; give the server as https://guardian.example.com`, 'invalid')
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:')
    throw new EnrolmentUrlError(`${url.protocol} is not a protocol Guardian speaks; give an https:// URL`, 'invalid')
  if (url.username || url.password)
    throw new EnrolmentUrlError('the server URL must not carry a user name or password', 'invalid')
  if (url.search || url.hash)
    throw new EnrolmentUrlError('the server URL must not carry a query or fragment', 'invalid')
  if (url.protocol === 'http:' && !isLoopbackHost(url.hostname) && !options.allowInsecureHttp)
    throw new EnrolmentUrlError(`${url.host} would receive the enrolment token and the host's credential in plaintext over http; use https`, 'plaintext')
  return url.toString().replace(/\/+$/, '')
}

export class GuardianApiClient {
  readonly baseUrl: string
  private credential: string | undefined
  private readonly fetchFn: typeof fetch
  private readonly timeoutMs: number

  constructor(options: GuardianApiClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '')
    this.credential = options.credential
    this.fetchFn = options.fetchImpl ?? fetch
    this.timeoutMs = options.timeoutMs ?? DEFAULT_API_TIMEOUT_MS
  }

  setCredential(credential: string): void {
    this.credential = credential
  }

  private async request<T>(method: string, routePath: string, body?: unknown, authenticated = true): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
    }
    if (body !== undefined)
      headers['Content-Type'] = 'application/json'
    if (authenticated) {
      if (!this.credential)
        throw new GuardianApiError(401, 'Host is not enrolled (missing credential)')
      headers.Authorization = `Bearer ${this.credential}`
    }

    // One signal covers the response body too, so a server that stops mid-body times out.
    const signal = AbortSignal.timeout(this.timeoutMs)
    let res: Response
    let text: string
    try {
      res = await this.fetchFn(`${this.baseUrl}${routePath}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal,
      })
      text = await res.text()
    }
    catch (err) {
      if (signal.aborted)
        throw new GuardianApiError(0, `${method} ${routePath} timed out after ${this.timeoutMs} ms`)
      throw err
    }
    let parsed: unknown = null
    if (text) {
      try {
        parsed = JSON.parse(text)
      }
      catch {
        parsed = text
      }
    }

    if (!res.ok) {
      const msg = parsed && typeof parsed === 'object' && 'error' in parsed
        ? String((parsed as { error: unknown }).error)
        : `HTTP ${res.status} on ${method} ${routePath}`
      throw new GuardianApiError(res.status, msg, parsed)
    }
    return parsed as T
  }

  enrol(input: EnrolRequest): Promise<EnrolmentResponse> {
    return this.request<EnrolmentResponse>('POST', '/api/hosts/enrol', input, false)
  }

  heartbeat(payload: HeartbeatReport): Promise<{ ok: boolean, pendingCommands?: HostCommand[] }> {
    return this.request('POST', '/api/ingest/heartbeat', payload)
  }

  ingestScans(scans: ScanReport[]): Promise<{ created: number, replayed: number }> {
    return this.request('POST', '/api/ingest/scans', { scans })
  }

  /**
   * Send a host-check run's findings. With the run's coverage, the server also resolves the
   * findings that its completed checks no longer report. `ageSeconds` is how long the report was
   * held before sending, so the server never lets it undo a later run's.
   */
  ingestFindings(findings: FindingReport[], coverage?: FindingCoverage, ageSeconds = 0): Promise<{ created: number, updated: number, resolved: number }> {
    return this.request('POST', '/api/ingest/findings', { findings, ...coverage, ...(ageSeconds > 0 ? { ageSeconds } : {}) })
  }

  /** Send an inventory run's CVE exposures, `ageSeconds` after it ran. */
  ingestCve(inventoryRun: string, exposures: CveExposureReport[], ageSeconds = 0): Promise<{ stored: number, superseded?: boolean }> {
    return this.request('POST', '/api/ingest/cve', { inventoryRun, exposures, ...(ageSeconds > 0 ? { ageSeconds } : {}) })
  }

  ingestWaf(events: WafEventReport[]): Promise<{ stored: number, duplicates: number }> {
    return this.request('POST', '/api/ingest/waf', { events })
  }

  pollCommands(): Promise<{ commands: HostCommand[] }> {
    return this.request('GET', '/api/hosts/commands')
  }

  ackCommand(id: number, status: 'completed' | 'failed', result?: Record<string, unknown>): Promise<{ id: number, status: string }> {
    return this.request('POST', `/api/hosts/commands/${id}/ack`, { status, result })
  }

  getHostPolicy(): Promise<{
    policy: Partial<GuardianPolicy> | null
    suppressions: Array<{ findingKey: string, check: string, reason: string | null, expiresAt: string | null }>
  }> {
    return this.request('GET', '/api/hosts/policy')
  }
}

export function loadEnrolmentConfig(filePath: string): StoredEnrolmentConfig | null {
  if (!fs.existsSync(filePath))
    return null
  const raw = fs.readFileSync(filePath, 'utf8')
  return JSON.parse(raw) as StoredEnrolmentConfig
}

export function saveEnrolmentConfig(filePath: string, config: StoredEnrolmentConfig): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 })
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`
  fs.writeFileSync(tmp, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 })
  fs.renameSync(tmp, filePath)
  fs.chmodSync(filePath, 0o600)
}
