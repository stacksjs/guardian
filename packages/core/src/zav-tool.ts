/**
 * Runs the `zav` command-line tool for host checks and CVE audits, and reads its reports.
 *
 * - A run has a deadline. zav starts in its own process group, and the whole group is killed at
 *   the deadline, so nothing it started is left behind.
 * - A run that does not produce a valid `zav.host.report/1` throws `ZavToolError`. A missing
 *   binary, a crash, a timeout or unreadable output is never reported as a clean host.
 *
 * The report schema is zav's `src/host/report.schema.json`.
 */
import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import process from 'node:process'
import {
  type CveAuditReport,
  type CveExposureReport,
  FINDING_CATEGORIES,
  type FindingCategory,
  type FindingReport,
  type HostCheckReport,
  type HostPlatform,
  type PackageEcosystem,
  SEVERITIES,
  type Severity,
} from './report'

export const DEFAULT_ZAV_TIMEOUT_MS = 10 * 60_000
/** zav's host check that inventories installed software against the CVE index. */
export const CVE_INVENTORY_CHECK = 'vulnerability.packages'
const MAX_OUTPUT_BYTES = 64 * 1024 * 1024

/** zav's exit codes for a completed run: 0 with no findings, 11 to 14 by the highest severity. */
const COMPLETED_EXIT_CODES = new Set([0, 11, 12, 13, 14])

export type ZavToolFailure = 'missing' | 'timeout' | 'failed' | 'output'

export class ZavToolError extends Error {
  constructor(message: string, readonly failure: ZavToolFailure) {
    super(message)
    this.name = 'ZavToolError'
  }
}

export interface ZavRunResult {
  exitCode: number | null
  stdout: string
  stderr: string
}

/**
 * Run zav to completion or until the deadline, when its whole process group is killed. `env`
 * replaces the environment zav runs with; without it zav inherits this process's.
 */
export function runZav(argv: string[], options: { timeoutMs?: number, env?: Record<string, string> } = {}): Promise<ZavRunResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_ZAV_TIMEOUT_MS
  const [command, ...args] = argv
  if (!command)
    return Promise.reject(new ZavToolError('no zav command given', 'missing'))

  return new Promise((resolve, reject) => {
    // detached: zav leads a new process group, so killing the group also kills its children.
    const child = spawn(command, args, { detached: true, stdio: ['ignore', 'pipe', 'pipe'], ...(options.env ? { env: options.env } : {}) })
    const stdout: Buffer[] = []
    const stderr: Buffer[] = []
    let bytes = 0
    let settled = false

    const killGroup = () => {
      if (child.pid === undefined)
        return
      try {
        process.kill(-child.pid, 'SIGKILL')
      }
      catch {
        // The group has already exited.
      }
    }
    const fail = (error: ZavToolError) => {
      if (settled)
        return
      settled = true
      clearTimeout(timer)
      killGroup()
      reject(error)
    }
    const timer = setTimeout(() => fail(new ZavToolError(`${command} ${args[0] ?? ''} did not finish within ${Math.round(timeoutMs / 1000)} s and was stopped`, 'timeout')), timeoutMs)

    const collect = (into: Buffer[]) => (chunk: Buffer) => {
      bytes += chunk.length
      if (bytes > MAX_OUTPUT_BYTES) {
        fail(new ZavToolError(`${command} wrote more than ${MAX_OUTPUT_BYTES / 1024 / 1024} MB of output`, 'output'))
        return
      }
      into.push(chunk)
    }
    child.stdout.on('data', collect(stdout))
    child.stderr.on('data', collect(stderr))

    child.on('error', (err: NodeJS.ErrnoException) => {
      fail(new ZavToolError(
        err.code === 'ENOENT'
          ? `${command} is not installed. Install zav (zig-anti-virus), or set GUARDIAN_ZAV_BIN to its path.`
          : `${command} could not start: ${err.message}`,
        err.code === 'ENOENT' ? 'missing' : 'failed',
      ))
    })
    child.on('close', (code) => {
      if (settled)
        return
      settled = true
      clearTimeout(timer)
      // zav has exited; anything it left running in its group goes too.
      killGroup()
      resolve({ exitCode: code, stdout: Buffer.concat(stdout).toString('utf8'), stderr: Buffer.concat(stderr).toString('utf8') })
    })
  })
}

interface ZavFinding {
  check: string
  severity: Severity
  category: FindingCategory
  title: string
  description: string
  remediation: string
  cve: string[]
  subject?: string
  pid?: number
  details: Record<string, string>
  downgraded?: { from: Severity, reason: string }
}

interface ZavHostReport {
  os: 'linux' | 'macos'
  tier: 'fast' | 'deep'
  score: number
  findings: ZavFinding[]
  skipped: Array<{ check: string, reason: string }>
  checks: string[]
  /** Findings zav's local suppressions held back, as the keys Guardian stores them under. */
  suppressedKeys: string[]
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function bad(message: string): never {
  throw new ZavToolError(`zav printed a report Guardian cannot read: ${message}`, 'output')
}

function readFinding(raw: unknown, index: number): ZavFinding {
  if (!isRecord(raw))
    bad(`finding ${index} is not an object`)
  const str = (key: string): string => {
    const v = raw[key]
    if (typeof v !== 'string' || v.length === 0)
      bad(`finding ${index} has no ${key}`)
    return v
  }
  const severity = str('severity') as Severity
  if (!SEVERITIES.includes(severity))
    bad(`finding ${index} has an unknown severity "${severity}"`)
  const category = str('category') as FindingCategory
  if (!FINDING_CATEGORIES.includes(category))
    bad(`finding ${index} has an unknown category "${category}"`)
  const details: Record<string, string> = {}
  if (isRecord(raw.details)) {
    for (const [k, v] of Object.entries(raw.details))
      details[k] = String(v)
  }
  return {
    check: str('check'),
    severity,
    category,
    title: str('title'),
    description: str('description'),
    remediation: str('remediation'),
    cve: Array.isArray(raw.cve) ? raw.cve.map(String) : [],
    subject: typeof raw.subject === 'string' && raw.subject.length > 0 ? raw.subject : undefined,
    pid: typeof raw.pid === 'number' ? raw.pid : undefined,
    details,
    downgraded: isRecord(raw.downgraded) ? { from: String(raw.downgraded.from) as Severity, reason: String(raw.downgraded.reason) } : undefined,
  }
}

/** Parse and check zav's JSON output for a run that completed. */
export function readZavReport(run: ZavRunResult, what: string): ZavHostReport {
  if (run.exitCode === null || !COMPLETED_EXIT_CODES.has(run.exitCode)) {
    const reason = run.stderr.trim().split('\n').filter(Boolean).pop() ?? `exit code ${run.exitCode ?? 'none'}`
    throw new ZavToolError(`zav ${what} failed: ${reason}`, 'failed')
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(run.stdout)
  }
  catch {
    bad('the output is not JSON')
  }
  if (!isRecord(parsed))
    bad('the output is not an object')
  if (parsed.schema !== 'zav.host.report/1')
    bad(`unsupported schema ${JSON.stringify(parsed.schema)}`)
  const host = isRecord(parsed.host) ? parsed.host : bad('no host')
  if (host.os !== 'linux' && host.os !== 'macos')
    bad(`unsupported os ${JSON.stringify(host.os)}`)
  const score = parsed.score
  if (typeof score !== 'number' || !Number.isInteger(score) || score < 0 || score > 100)
    bad('no score')
  if (!Array.isArray(parsed.findings))
    bad('no findings list')
  const skipped: Array<{ check: string, reason: string }> = []
  for (const key of ['coverage', 'disabled'] as const) {
    for (const entry of Array.isArray(parsed[key]) ? parsed[key] : []) {
      if (isRecord(entry) && typeof entry.check === 'string')
        skipped.push({ check: entry.check, reason: key === 'disabled' ? `disabled: ${String(entry.reason)}` : String(entry.reason) })
    }
  }
  return {
    os: host.os,
    tier: parsed.tier === 'deep' ? 'deep' : 'fast',
    score,
    findings: parsed.findings.map(readFinding),
    skipped,
    checks: Array.isArray(parsed.checks) ? parsed.checks.map(String) : [],
    suppressedKeys: (Array.isArray(parsed.suppressed) ? parsed.suppressed : [])
      .filter(isRecord)
      .filter(s => typeof s.check === 'string' && typeof s.title === 'string')
      .map(s => zavFindingKey({ check: String(s.check), title: String(s.title), subject: typeof s.subject === 'string' && s.subject.length > 0 ? s.subject : undefined })),
  }
}

/**
 * A stable key for a finding, so a repeated check updates the same row: the check and what it is
 * about, or the check and its title when it names no subject. Hashed when it would not fit.
 */
export function zavFindingKey(finding: Pick<ZavFinding, 'check' | 'subject' | 'title'>): string {
  const key = `${finding.check}:${finding.subject ?? finding.title}`
  if (key.length <= 255)
    return key
  return `${finding.check}:sha256:${createHash('sha256').update(finding.subject ?? finding.title).digest('hex')}`
}

function findingReport(f: ZavFinding): FindingReport {
  return {
    findingKey: zavFindingKey(f),
    check: f.check,
    category: f.category,
    severity: f.severity,
    title: f.title,
    remediation: f.remediation,
    details: {
      ...f.details,
      description: f.description,
      ...(f.subject ? { subject: f.subject } : {}),
      ...(f.cve.length > 0 ? { cve: f.cve } : {}),
      ...(f.pid !== undefined ? { pid: f.pid } : {}),
      ...(f.downgraded ? { downgradedFrom: f.downgraded.from, downgradeReason: f.downgraded.reason } : {}),
    },
  }
}

export function hostCheckReportFromZav(report: ZavHostReport, scannedAt = new Date().toISOString()): HostCheckReport {
  return {
    platform: report.os satisfies HostPlatform,
    score: report.score,
    deep: report.tier === 'deep',
    scannedAt,
    skippedChecks: report.skipped,
    findings: report.findings.map(findingReport),
    coverage: {
      // A check that ran with reduced coverage (it failed, or could not see everything) proves
      // nothing about the findings it did not report, so only checks with none count.
      completedChecks: report.checks.filter(check => !report.skipped.some(s => s.check === check)),
      suppressedKeys: report.suppressedKeys,
    },
  }
}

/** OSV and package-manager ecosystem names, as zav reports them, in Guardian's terms. */
export function packageEcosystem(name: string): PackageEcosystem {
  const base = (name.split(':')[0] ?? '').toLowerCase()
  switch (base) {
    case 'dpkg': case 'debian': case 'ubuntu':
      return 'dpkg'
    case 'rpm': case 'rocky linux': case 'almalinux': case 'red hat': case 'opensuse': case 'suse': case 'mageia':
      return 'rpm'
    case 'apk': case 'alpine': case 'wolfi': case 'chainguard':
      return 'apk'
    case 'homebrew': case 'pantry': case 'npm': case 'go': case 'maven': case 'rubygems': case 'nuget': case 'packagist': case 'macos-app':
      return base
    case 'pypi':
      return 'pypi'
    case 'crates.io':
      return 'cargo'
    default:
      return 'other'
  }
}

export function cveAuditReportFromZav(report: ZavHostReport, scannedAt = new Date().toISOString()): CveAuditReport {
  const exposures: CveExposureReport[] = []
  for (const f of report.findings) {
    const d = f.details
    // An exposure names a package, its version and the advisory; a finding without them is not one.
    if (f.category !== 'vulnerability' || !d.package || !d.version || !f.cve[0])
      continue
    const cvss = Number(d.cvss)
    exposures.push({
      package: d.package,
      ecosystem: packageEcosystem(d.ecosystem ?? ''),
      installedVersion: d.version,
      fixedVersion: d.fixed ? d.fixed : null,
      cveId: f.cve[0],
      cvss: Number.isFinite(cvss) && cvss > 0 ? cvss : null,
      severity: f.severity,
      kev: d.kev === 'true',
      kevDueDate: null,
    })
  }
  return {
    inventoryRun: randomUUID(),
    scannedAt,
    checks: report.checks,
    skippedChecks: report.skipped,
    exposures,
  }
}
