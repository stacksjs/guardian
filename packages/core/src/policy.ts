/**
 * Guardian scanning policy model: surfaces, watched paths, exclusions, limits, fail-closed mode,
 * schedules, and finding suppressions. Shared across the CLI, desktop agent, and server.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'

export const SCAN_SURFACES = ['uploads', 'mail', 'realtime', 'scheduled', 'downloads', 'cli'] as const
export type ScanSurface = typeof SCAN_SURFACES[number]

export interface PolicyLimits {
  maxFileSize: number
  maxArchiveDepth: number
  maxFilesPerArchive: number
  timeoutMs: number
}

export interface PolicySuppression {
  findingKey: string
  check?: string
  reason: string
  expiresAt?: string | null
}

export interface GuardianPolicy {
  name: string
  description?: string | null
  surfaces: ScanSurface[]
  paths: string[]
  exclusions: string[]
  failClosed: boolean
  limits: PolicyLimits
  schedule: string | null
  suppressions: PolicySuppression[]
}

export const DEFAULT_POLICY_LIMITS: PolicyLimits = {
  maxFileSize: 100 * 1024 * 1024,
  maxArchiveDepth: 17,
  maxFilesPerArchive: 10_000,
  timeoutMs: 30_000,
}

export function defaultPolicy(name = 'default'): GuardianPolicy {
  return {
    name,
    description: 'Default Guardian protection policy',
    surfaces: ['uploads', 'mail', 'realtime', 'downloads'],
    paths: [],
    exclusions: ['**/.git/**', '**/node_modules/**'],
    failClosed: true,
    limits: { ...DEFAULT_POLICY_LIMITS },
    schedule: '0 3 * * *',
    suppressions: [],
  }
}

/** Validate a policy object and return any schema errors. */
export function validatePolicy(policy: unknown): string[] {
  const errors: string[] = []
  if (!policy || typeof policy !== 'object')
    return ['Policy must be an object']
  const p = policy as Partial<GuardianPolicy>
  if (!p.name || typeof p.name !== 'string' || p.name.length > 120)
    errors.push('name must be a string between 1 and 120 characters')
  if (!Array.isArray(p.surfaces)) {
    errors.push('surfaces must be an array')
  }
  else {
    for (const s of p.surfaces) {
      if (!SCAN_SURFACES.includes(s as ScanSurface))
        errors.push(`Unknown surface "${String(s)}"`)
    }
  }
  if (p.paths !== undefined && (!Array.isArray(p.paths) || p.paths.some(v => typeof v !== 'string')))
    errors.push('paths must be an array of strings')
  if (p.exclusions !== undefined && (!Array.isArray(p.exclusions) || p.exclusions.some(v => typeof v !== 'string')))
    errors.push('exclusions must be an array of strings')
  if (typeof p.failClosed !== 'boolean')
    errors.push('failClosed must be a boolean')
  if (p.limits !== undefined) {
    if (typeof p.limits !== 'object' || p.limits === null) {
      errors.push('limits must be an object')
    }
    else {
      if (!Number.isInteger(p.limits.maxFileSize) || p.limits.maxFileSize <= 0)
        errors.push('limits.maxFileSize must be a positive integer')
      if (!Number.isInteger(p.limits.maxArchiveDepth) || p.limits.maxArchiveDepth < 0 || p.limits.maxArchiveDepth > 64)
        errors.push('limits.maxArchiveDepth must be between 0 and 64')
      if (!Number.isInteger(p.limits.maxFilesPerArchive) || p.limits.maxFilesPerArchive <= 0)
        errors.push('limits.maxFilesPerArchive must be a positive integer')
      if (!Number.isInteger(p.limits.timeoutMs) || p.limits.timeoutMs < 100)
        errors.push('limits.timeoutMs must be at least 100 ms')
    }
  }
  if (p.schedule !== undefined && p.schedule !== null && typeof p.schedule !== 'string')
    errors.push('schedule must be a cron string or null')
  if (p.suppressions !== undefined && !Array.isArray(p.suppressions))
    errors.push('suppressions must be an array')
  return errors
}

/** Normalize untrusted input into a validated GuardianPolicy. */
export function parsePolicy(raw: unknown): GuardianPolicy {
  const base = defaultPolicy()
  if (!raw || typeof raw !== 'object')
    throw new Error('Policy must be a JSON object')
  const obj = raw as Record<string, unknown>
  const rawLimits = (obj.limits && typeof obj.limits === 'object' ? obj.limits : {}) as Partial<PolicyLimits>
  const candidate: GuardianPolicy = {
    name: typeof obj.name === 'string' && obj.name.trim() ? obj.name.trim() : base.name,
    description: typeof obj.description === 'string' ? obj.description : null,
    surfaces: Array.isArray(obj.surfaces) ? obj.surfaces as ScanSurface[] : base.surfaces,
    paths: Array.isArray(obj.paths) ? obj.paths.map(String) : base.paths,
    exclusions: Array.isArray(obj.exclusions) ? obj.exclusions.map(String) : base.exclusions,
    failClosed: typeof obj.failClosed === 'boolean' ? obj.failClosed : base.failClosed,
    limits: {
      maxFileSize: rawLimits.maxFileSize ?? base.limits.maxFileSize,
      maxArchiveDepth: rawLimits.maxArchiveDepth ?? base.limits.maxArchiveDepth,
      maxFilesPerArchive: rawLimits.maxFilesPerArchive ?? base.limits.maxFilesPerArchive,
      timeoutMs: rawLimits.timeoutMs ?? base.limits.timeoutMs,
    },
    schedule: obj.schedule === null ? null : typeof obj.schedule === 'string' ? obj.schedule : base.schedule,
    suppressions: Array.isArray(obj.suppressions) ? obj.suppressions as PolicySuppression[] : [],
  }
  const errors = validatePolicy(candidate)
  if (errors.length > 0)
    throw new Error(`Invalid policy: ${errors.join('; ')}`)
  return candidate
}

/** Load a JSON policy from disk. */
export function loadPolicyFromFile(filePath: string): GuardianPolicy {
  const raw = fs.readFileSync(filePath, 'utf8')
  return parsePolicy(JSON.parse(raw))
}

/** Atomically save a policy to disk. */
export function savePolicyToFile(filePath: string, policy: GuardianPolicy): void {
  const errors = validatePolicy(policy)
  if (errors.length > 0)
    throw new Error(`Invalid policy: ${errors.join('; ')}`)
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`
  fs.writeFileSync(tmp, `${JSON.stringify(policy, null, 2)}\n`, { mode: 0o600 })
  fs.renameSync(tmp, filePath)
}

/** Merge a server policy on top of a local base policy, deduplicating exclusions and suppressions. */
export function mergePolicies(base: GuardianPolicy, override: Partial<GuardianPolicy>): GuardianPolicy {
  const suppressionsMap = new Map<string, PolicySuppression>()
  for (const s of [...base.suppressions, ...(override.suppressions ?? [])])
    suppressionsMap.set(s.findingKey, s)

  return {
    name: override.name ?? base.name,
    description: override.description !== undefined ? override.description : base.description,
    surfaces: override.surfaces ? [...new Set(override.surfaces)] : [...base.surfaces],
    paths: override.paths ? [...new Set(override.paths)] : [...base.paths],
    exclusions: [...new Set([...base.exclusions, ...(override.exclusions ?? [])])],
    failClosed: override.failClosed ?? base.failClosed,
    limits: {
      ...base.limits,
      ...(override.limits ?? {}),
    },
    schedule: override.schedule !== undefined ? override.schedule : base.schedule,
    suppressions: [...suppressionsMap.values()],
  }
}

export interface PolicyDiffEntry {
  field: string
  before: unknown
  after: unknown
}

/** Produce a structured field-level diff between two policies for review before saving. */
export function diffPolicies(before: GuardianPolicy, after: GuardianPolicy): PolicyDiffEntry[] {
  const fields: Array<keyof GuardianPolicy> = [
    'name',
    'description',
    'surfaces',
    'paths',
    'exclusions',
    'failClosed',
    'limits',
    'schedule',
    'suppressions',
  ]
  const changes: PolicyDiffEntry[] = []
  for (const field of fields) {
    if (JSON.stringify(before[field]) !== JSON.stringify(after[field])) {
      changes.push({
        field,
        before: before[field],
        after: after[field],
      })
    }
  }
  return changes
}

type PathTest = (normalizedTarget: string) => boolean

/** Compiled exclusion patterns, so a walk over many files builds each one once. */
const compiledPatterns = new Map<string, PathTest>()

function compilePattern(pattern: string): PathTest {
  const cached = compiledPatterns.get(pattern)
  if (cached)
    return cached
  const normalizedPattern = pattern.replaceAll('\\', '/')
  let test: PathTest
  if (!normalizedPattern.includes('*') && !normalizedPattern.includes('?')) {
    test = target => target === normalizedPattern
      || target.startsWith(`${normalizedPattern}/`)
      || target.includes(`/${normalizedPattern}/`)
      || target.endsWith(`/${normalizedPattern}`)
  }
  else {
    const escaped = normalizedPattern
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*\*\//g, '\u0001')
      .replace(/\*\*/g, '\u0002')
      .replace(/\*/g, '[^/]*')
      .replace(/\?/g, '[^/]')
      .replace(/\u0001/g, '(?:.*/)?')
      .replace(/\u0002/g, '.*')
    const regex = new RegExp(`^(?:.*/)?${escaped}$`)
    test = target => regex.test(target)
  }
  compiledPatterns.set(pattern, test)
  return test
}

export interface PathExclusions {
  /** Whether the file or folder at `filePath` is excluded. */
  excludes: (filePath: string) => boolean
  /**
   * Whether everything under the folder at `dirPath` is excluded, so a walk need not enter it:
   * the folder itself matches, or its path with a trailing slash does. The latter holds only
   * when the rest of a pattern is `*` or `**`, which match any entry inside, so a folder such
   * as `node_modules` is skipped whole under a pattern like `node_modules/**` as well as under
   * `node_modules` itself.
   */
  prunes: (dirPath: string) => boolean
}

/** The exclusions of a policy and of the command line, compiled once for a walk. */
export function pathExclusions(policy?: GuardianPolicy | null, extraExclusions: readonly string[] = []): PathExclusions {
  const tests = [...(policy?.exclusions ?? []), ...extraExclusions].map(compilePattern)
  const matches = (target: string) => tests.some(test => test(target))
  return {
    excludes: filePath => matches(filePath.replaceAll('\\', '/')),
    prunes: (dirPath) => {
      const target = dirPath.replaceAll('\\', '/')
      return matches(target) || matches(`${target}/`)
    },
  }
}

/** Check whether a file path matches any exclusion pattern in a policy or extra CLI exclusions. */
export function shouldExcludePath(filePath: string, policy?: GuardianPolicy | null, extraExclusions: readonly string[] = []): boolean {
  return pathExclusions(policy, extraExclusions).excludes(filePath)
}

/** Check whether a finding is actively suppressed (ignoring expired suppressions). */
export function isFindingSuppressed(findingKey: string, policy: GuardianPolicy, nowMs = Date.now()): boolean {
  const entry = policy.suppressions.find(s => s.findingKey === findingKey)
  if (!entry)
    return false
  if (entry.expiresAt) {
    const exp = Date.parse(entry.expiresAt)
    if (Number.isFinite(exp) && exp <= nowMs)
      return false
  }
  return true
}
