/**
 * Canonical report types, severity scale, and exit-code mapping shared across
 * Guardian's CLI, desktop agent, and server ingest API (P10.02).
 */

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const
export type Severity = typeof SEVERITIES[number]

export type DetectionSource = 'clamav' | 'guardian' | 'malwarebazaar' | 'heuristic'
export type DetectionAction = 'reported' | 'blocked' | 'quarantined' | 'deleted'
export type ScanTrigger = 'manual' | 'scheduled' | 'upload' | 'realtime' | 'mail'
export const HOST_PLATFORMS = ['linux', 'macos', 'windows'] as const
export type HostPlatform = typeof HOST_PLATFORMS[number]

/** The platform this process runs on, as a report names it. */
export function currentPlatform(): HostPlatform {
  if (process.platform === 'darwin')
    return 'macos'
  if (process.platform === 'win32')
    return 'windows'
  return 'linux'
}
export const HOST_ROLES = ['server', 'desktop'] as const
export type HostRole = typeof HOST_ROLES[number]

/** Host-check categories, exactly as `zav host` reports them (zav's `src/host/finding.zig`). */
export const FINDING_CATEGORIES = ['malware', 'process', 'network', 'kernel', 'boot', 'persistence', 'access', 'credential', 'privilege', 'hardening', 'container', 'integrity', 'vulnerability'] as const
export type FindingCategory = typeof FINDING_CATEGORIES[number]

/** Package ecosystems a CVE exposure names. What zav inventories outside these is `other`. */
export const PACKAGE_ECOSYSTEMS = ['dpkg', 'rpm', 'apk', 'homebrew', 'pantry', 'npm', 'pypi', 'go', 'cargo', 'maven', 'rubygems', 'nuget', 'packagist', 'macos-app', 'other'] as const
export type PackageEcosystem = typeof PACKAGE_ECOSYSTEMS[number]

export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity)
}

export function compareSeverity(a: Severity, b: Severity): number {
  return severityRank(a) - severityRank(b)
}

export function maxSeverity(severities: readonly Severity[]): Severity | null {
  let highest: Severity | null = null
  for (const s of severities) {
    if (highest === null || severityRank(s) > severityRank(highest))
      highest = s
  }
  return highest
}

/**
 * Exit codes by severity (P10.04):
 * - 0: clean / no findings meeting threshold
 * - 1: suspicious, info, or low
 * - 2: infected, medium, or high
 * - 3: critical
 * - 4: runtime or usage error
 */
export function exitCodeForSeverity(severity: Severity | null, hasError = false): 0 | 1 | 2 | 3 | 4 {
  if (hasError)
    return 4
  if (severity === null)
    return 0
  if (severity === 'critical')
    return 3
  if (severity === 'high' || severity === 'medium')
    return 2
  return 1
}

export interface QuarantineMetadata {
  storedAt: string
  originalPath?: string
  size: number
}

export interface DetectionReport {
  path: string
  containerPath?: string | null
  signature: string
  source: DetectionSource
  severity: Severity
  sha256?: string | null
  action: DetectionAction
  quarantine?: QuarantineMetadata | null
}

export interface ScanReport {
  scanKey: string
  target: string
  trigger: ScanTrigger
  startedAt: string
  finishedAt?: string | null
  files: number
  bytes: number
  infected: number
  limited: number
  errors: number
  engineVersion?: string | null
  databaseVersion?: string | null
  detections: DetectionReport[]
}

export interface FindingReport {
  findingKey: string
  check: string
  category: FindingCategory
  severity: Severity
  title: string
  remediation?: string | null
  details?: Record<string, unknown> | null
  seenAt?: string | null
}

/**
 * What a host-check run covered, sent with its findings so the server can resolve the findings a
 * check no longer reports, and only those.
 */
export interface FindingCoverage {
  /** Checks that ran to the end with full coverage: a finding of theirs not reported is gone. */
  completedChecks: string[]
  /** Keys of findings the host still has but zav's local suppressions kept out of the report. */
  suppressedKeys: string[]
}

export interface HostCheckReport {
  platform: HostPlatform
  score: number
  deep: boolean
  scannedAt: string
  skippedChecks: Array<{ check: string, reason: string }>
  findings: FindingReport[]
  coverage: FindingCoverage
}

export interface CveExposureReport {
  package: string
  ecosystem: PackageEcosystem
  installedVersion: string
  fixedVersion?: string | null
  cveId: string
  cvss?: number | null
  severity: Severity
  kev: boolean
  kevDueDate?: string | null
}

export interface CveAuditReport {
  inventoryRun: string
  scannedAt: string
  /** The checks zav ran. */
  checks: string[]
  /** Checks that could not run, and why. */
  skippedChecks: Array<{ check: string, reason: string }>
  exposures: CveExposureReport[]
}

export interface WafEventReport {
  eventId: string
  occurredAt: string
  site: string
  ruleId?: number | null
  anomalyScore: number
  action: 'passed' | 'logged' | 'blocked'
  /** Omit, or send null, when the client's address is not known. */
  clientIp?: string | null
  method: string
  path: string
  messages: string[]
}

export interface HeartbeatReport {
  agentVersion?: string
  databaseVersion?: string
  protection?: {
    realtime: boolean
    daemonHealthy: boolean
    engine: string
    /** What scans: `native`, `socket`, or `baseline` (the EICAR test signature only). */
    coverage?: 'native' | 'socket' | 'baseline'
    /** Why the configured engine is not scanning, when it is not. */
    degradedReason?: string | null
    fullDiskAccess?: boolean
    watchedPaths?: string[]
    signaturesUpdatedAt?: string | null
  }
}

export interface HostCommand {
  id: number
  kind: 'quarantine_restore' | 'quarantine_delete' | 'policy_sync' | 'scan_now' | 'feed_update'
  payload: Record<string, unknown> | null
  status: 'pending' | 'delivered' | 'completed' | 'failed'
  overrideSignature: boolean
  reason: string | null
  issuedBy: string | null
  createdAt: string | null
}

const RFC3339_WITH_ZONE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})$/i

/** Validate a ScanReport against the P10.02 ingest schema before sending or testing. */
export function validateScanReportForIngest(report: ScanReport): string[] {
  const errors: string[] = []
  if (!report.scanKey || report.scanKey.length > 64)
    errors.push('scanKey must be 1 to 64 characters')
  if (!report.target || report.target.length > 1024)
    errors.push('target must be 1 to 1024 characters')
  if (!RFC3339_WITH_ZONE.test(report.startedAt))
    errors.push('startedAt must be an RFC 3339 timestamp with a zone')
  if (report.finishedAt && !RFC3339_WITH_ZONE.test(report.finishedAt))
    errors.push('finishedAt must be an RFC 3339 timestamp with a zone')
  if (!Number.isInteger(report.files) || report.files < 0)
    errors.push('files must be a non-negative integer')
  if (!Number.isInteger(report.bytes) || report.bytes < 0)
    errors.push('bytes must be a non-negative integer')
  if (!Number.isInteger(report.limited) || report.limited < 0)
    errors.push('limited must be a non-negative integer')
  if (!Number.isInteger(report.errors) || report.errors < 0)
    errors.push('errors must be a non-negative integer')
  if (!Array.isArray(report.detections)) {
    errors.push('detections must be an array')
  }
  else {
    for (let i = 0; i < report.detections.length; i++) {
      const d = report.detections[i]!
      if (!d.path || d.path.length > 4096)
        errors.push(`detections[${i}].path must be 1 to 4096 characters`)
      if (!d.signature || d.signature.length > 255)
        errors.push(`detections[${i}].signature must be 1 to 255 characters`)
      if (!SEVERITIES.includes(d.severity))
        errors.push(`detections[${i}].severity must be one of ${SEVERITIES.join(', ')}`)
      if (d.sha256 && !/^[0-9a-f]{64}$/i.test(d.sha256))
        errors.push(`detections[${i}].sha256 must be a 64-character hex digest`)
    }
  }
  return errors
}

export function createScanReport(input: {
  target: string
  trigger?: ScanTrigger
  startedAt?: string
  finishedAt?: string
  files: number
  bytes: number
  limited?: number
  errors?: number
  engineVersion?: string | null
  databaseVersion?: string | null
  detections: DetectionReport[]
  scanKey?: string
}): ScanReport {
  return {
    scanKey: input.scanKey ?? crypto.randomUUID(),
    target: input.target,
    trigger: input.trigger ?? 'manual',
    startedAt: input.startedAt ?? new Date().toISOString(),
    finishedAt: input.finishedAt ?? new Date().toISOString(),
    files: input.files,
    bytes: input.bytes,
    infected: input.detections.length,
    limited: input.limited ?? 0,
    errors: input.errors ?? 0,
    engineVersion: input.engineVersion ?? null,
    databaseVersion: input.databaseVersion ?? null,
    detections: input.detections,
  }
}
