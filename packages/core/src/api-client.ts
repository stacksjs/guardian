/**
 * Typed HTTP client for the Guardian server host API (P10.02 & P10.13) plus local enrolment
 * state persistence with 0600 permissions.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { GuardianPolicy } from './policy'
import type {
  CveExposureReport,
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
}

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

export class GuardianApiClient {
  readonly baseUrl: string
  private credential: string | undefined
  private readonly fetchFn: typeof fetch

  constructor(options: GuardianApiClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '')
    this.credential = options.credential
    this.fetchFn = options.fetchImpl ?? fetch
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

    const res = await this.fetchFn(`${this.baseUrl}${routePath}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    })

    const text = await res.text()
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

  ingestFindings(findings: FindingReport[]): Promise<{ created: number, updated: number }> {
    return this.request('POST', '/api/ingest/findings', { findings })
  }

  ingestCve(inventoryRun: string, exposures: CveExposureReport[]): Promise<{ stored: number }> {
    return this.request('POST', '/api/ingest/cve', { inventoryRun, exposures })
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

  getFeedKey(): Promise<FeedKeyInfo> {
    return this.request('GET', '/api/feeds/key')
  }

  async getFeedManifest(kind: 'rules' | 'cve', ifNoneMatch?: string): Promise<{ status: number, etag: string | null, manifest: Record<string, unknown> | null }> {
    if (!this.credential)
      throw new GuardianApiError(401, 'Host is not enrolled (missing credential)')
    const headers: Record<string, string> = { Authorization: `Bearer ${this.credential}` }
    if (ifNoneMatch)
      headers['If-None-Match'] = ifNoneMatch
    const res = await this.fetchFn(`${this.baseUrl}/api/feeds/${kind}/manifest`, { headers })
    if (res.status === 304)
      return { status: 304, etag: res.headers.get('etag'), manifest: null }
    if (!res.ok)
      throw new GuardianApiError(res.status, `Feed manifest request failed (${res.status})`)
    return {
      status: res.status,
      etag: res.headers.get('etag'),
      manifest: await res.json() as Record<string, unknown>,
    }
  }

  async downloadFeedBlob(kind: 'rules' | 'cve', ifMatch?: string, ifNoneMatch?: string): Promise<{ status: number, bytes: Uint8Array | null, etag: string | null }> {
    if (!this.credential)
      throw new GuardianApiError(401, 'Host is not enrolled (missing credential)')
    const headers: Record<string, string> = { Authorization: `Bearer ${this.credential}` }
    if (ifMatch)
      headers['If-Match'] = ifMatch
    if (ifNoneMatch)
      headers['If-None-Match'] = ifNoneMatch
    const res = await this.fetchFn(`${this.baseUrl}/api/feeds/${kind}/blob`, { headers })
    if (res.status === 304)
      return { status: 304, bytes: null, etag: res.headers.get('etag') }
    if (!res.ok)
      throw new GuardianApiError(res.status, `Feed blob request failed (${res.status})`)
    return {
      status: res.status,
      bytes: new Uint8Array(await res.arrayBuffer()),
      etag: res.headers.get('etag'),
    }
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
