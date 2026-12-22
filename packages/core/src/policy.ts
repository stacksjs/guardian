/**
 * Guardian scanning policy model: surfaces, watched paths, exclusions, limits, fail-closed mode,
 * schedules, and finding suppressions. Shared across the CLI, desktop agent, and server.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import { parseTimestampInput, parseUtcMs } from './time'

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

/** Limits on what a policy may list, so one policy stays cheap to store, push and apply. */
export const POLICY_LIMITS = {
  // The name, description and schedule are kept in the dashboard's policies table at these lengths.
  nameLength: 120,
  descriptionLength: 1000,
  scheduleLength: 120,
  exclusions: 256,
  patternLength: 512,
  paths: 256,
  pathLength: 4096,
  suppressions: 5000,
  findingKeyLength: 200,
  reasonLength: 1000,
} as const

// Control characters have no place in a path or pattern, and \u0001 to \u0004 would be read as
// the matcher's own markers.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001F\u007F]/

function listOfStrings(errors: string[], field: string, value: unknown, max: number, maxLength: number): void {
  if (value === undefined)
    return
  if (!Array.isArray(value) || value.some(v => typeof v !== 'string')) {
    errors.push(`${field} must be an array of strings`)
    return
  }
  if (value.length > max)
    errors.push(`${field} may list at most ${max} entries`)
  if (value.some((v: string) => v.length === 0 || v.length > maxLength || CONTROL.test(v)))
    errors.push(`each of ${field} must be 1 to ${maxLength} characters, without control characters`)
}

/** Validate a policy object and return any schema errors. */
export function validatePolicy(policy: unknown): string[] {
  const errors: string[] = []
  if (!policy || typeof policy !== 'object')
    return ['Policy must be an object']
  const p = policy as Partial<GuardianPolicy>
  if (!p.name || typeof p.name !== 'string' || p.name.length > POLICY_LIMITS.nameLength)
    errors.push(`name must be a string between 1 and ${POLICY_LIMITS.nameLength} characters`)
  if (p.description !== undefined && p.description !== null && (typeof p.description !== 'string' || p.description.length > POLICY_LIMITS.descriptionLength))
    errors.push(`description must be at most ${POLICY_LIMITS.descriptionLength} characters`)
  if (!Array.isArray(p.surfaces)) {
    errors.push('surfaces must be an array')
  }
  else {
    for (const s of p.surfaces) {
      if (!SCAN_SURFACES.includes(s as ScanSurface))
        errors.push(`Unknown surface "${String(s)}"`)
    }
  }
  listOfStrings(errors, 'paths', p.paths, POLICY_LIMITS.paths, POLICY_LIMITS.pathLength)
  listOfStrings(errors, 'exclusions', p.exclusions, POLICY_LIMITS.exclusions, POLICY_LIMITS.patternLength)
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
  if (p.schedule !== undefined && p.schedule !== null && (typeof p.schedule !== 'string' || p.schedule.length > POLICY_LIMITS.scheduleLength))
    errors.push(`schedule must be a cron string of at most ${POLICY_LIMITS.scheduleLength} characters, or null`)
  if (p.suppressions !== undefined) {
    if (!Array.isArray(p.suppressions)) {
      errors.push('suppressions must be an array')
    }
    else {
      if (p.suppressions.length > POLICY_LIMITS.suppressions)
        errors.push(`suppressions may list at most ${POLICY_LIMITS.suppressions} entries`)
      p.suppressions.forEach((entry, i) => {
        const s = entry as Partial<PolicySuppression> | null
        if (!s || typeof s !== 'object') {
          errors.push(`suppressions[${i}] must be an object`)
          return
        }
        if (typeof s.findingKey !== 'string' || s.findingKey.length === 0 || s.findingKey.length > POLICY_LIMITS.findingKeyLength)
          errors.push(`suppressions[${i}].findingKey must be a string of 1 to ${POLICY_LIMITS.findingKeyLength} characters`)
        if (typeof s.reason !== 'string' || s.reason.length > POLICY_LIMITS.reasonLength)
          errors.push(`suppressions[${i}].reason must be a string of at most ${POLICY_LIMITS.reasonLength} characters`)
        if (s.check !== undefined && typeof s.check !== 'string')
          errors.push(`suppressions[${i}].check must be a string`)
        // An expiry that does not parse would never pass, leaving the finding hidden for good.
        if (s.expiresAt !== undefined && s.expiresAt !== null && !Number.isFinite(parseTimestampInput(s.expiresAt)))
          errors.push(`suppressions[${i}].expiresAt must be an ISO 8601 date or date and time, or null`)
      })
    }
  }
  return errors
}

/**
 * A suppression with its expiry written as a UTC instant, so every host reads the same moment
 * whatever its own time zone. An expiry that does not parse is kept as written, for validation
 * to name.
 */
function utcSuppressionExpiry(entry: PolicySuppression): PolicySuppression {
  if (!entry || typeof entry !== 'object' || typeof entry.expiresAt !== 'string')
    return entry
  const ms = parseTimestampInput(entry.expiresAt)
  return Number.isFinite(ms) ? { ...entry, expiresAt: new Date(ms).toISOString() } : entry
}

/** Normalize untrusted input into a validated GuardianPolicy. */
export function parsePolicy(raw: unknown): GuardianPolicy {
  const candidate = normalizePolicy(raw)
  const errors = validatePolicy(candidate)
  if (errors.length > 0)
    throw new Error(`Invalid policy: ${errors.join('; ')}`)
  return candidate
}

/**
 * Fill a policy's missing fields with the defaults, without validating it: for showing a policy
 * stored before a rule it now breaks, so it can be seen and corrected. Anything applied goes
 * through `parsePolicy`.
 */
export function normalizePolicy(raw: unknown): GuardianPolicy {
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
    suppressions: Array.isArray(obj.suppressions) ? (obj.suppressions as PolicySuppression[]).map(utcSuppressionExpiry) : [],
  }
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
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 })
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

/**
 * Compiled exclusion patterns, so a walk over many files builds each one once. The most recently
 * used are kept: the policy simulator compiles whatever patterns it is sent, so a cache without a
 * limit would grow with every request.
 */
const compiledPatterns = new Map<string, PathTest>()
const MAX_COMPILED_PATTERNS = 1024

/** How many compiled patterns are cached now; for tests. */
export function compiledPatternCount(): number {
  return compiledPatterns.size
}

// Glob pieces: a literal character, `?` (one character but `/`), `*` (any run without `/`),
// `**` (any run at all) and `**/` (any run of whole leading folders, or none).
const LIT = 0
const ONE = 1
const STAR = 2
const ANY = 3
const DIRS = 4
const SLASH = 47

/** How many matcher states one pattern may cache before it stops caching and steps directly. */
const MAX_CACHED_STATES = 2048

/**
 * A glob as a matcher that reads each character of a path once, however the pattern is built:
 * `**` and `*` translated to a regular expression backtrack, so a pattern such as
 * `**\/**\/**\/x` took minutes on a deep path. It accepts exactly what that expression,
 * `^(?:.*\/)?<glob>$`, accepted. States are sets of positions in the pattern, built as paths
 * need them and cached, so a common pattern costs a table lookup per character; past
 * `maxCachedStates` the rest are computed as they are reached, still once per character.
 * The pattern is taken as written, with `/` separators.
 */
export function compileGlob(pattern: string, maxCachedStates = MAX_CACHED_STATES): PathTest {
  // The same order of replacement as the expression it replaces: `**/`, then `**`, then `*`.
  const marked = pattern
    .replace(/\*\*\//g, '\u0001')
    .replace(/\*\*/g, '\u0002')
    .replace(/\*/g, '\u0003')
    .replace(/\?/g, '\u0004')
  // A leading `**/` stands for the expression's `^(?:.*\/)?`: the glob may match any tail of
  // the path that starts a folder.
  const kinds: number[] = [DIRS]
  const codes: number[] = [0]
  for (let i = 0; i < marked.length; i++) {
    const code = marked.charCodeAt(i)
    const kind = code === 1 ? DIRS : code === 2 ? ANY : code === 3 ? STAR : code === 4 ? ONE : LIT
    kinds.push(kind)
    codes.push(kind === LIT ? code : 0)
  }
  const end = kinds.length

  // Character classes: 0 is `/`, 1 is any character the pattern does not name, and each
  // literal the pattern names has its own.
  const classOf = new Map<number, number>()
  const classCode: number[] = [SLASH, -1]
  for (let i = 0; i < end; i++) {
    if (kinds[i] === LIT && codes[i] !== SLASH && !classOf.has(codes[i]!)) {
      classOf.set(codes[i]!, classCode.length)
      classCode.push(codes[i]!)
    }
  }
  const classCount = classCode.length
  const charClass = (code: number) => code === SLASH ? 0 : (classOf.get(code) ?? 1)

  // Positions 0..end-1 wait before that piece, `end` has matched it all, and `end + 1 + k`
  // is inside the folders of the `**/` at k, which leaves it on a `/`.
  const closure = (seed: number[]): number[] => {
    const seen = new Set<number>()
    const work = [...seed]
    while (work.length > 0) {
      const state = work.pop()!
      if (seen.has(state))
        continue
      seen.add(state)
      if (state < end) {
        const kind = kinds[state]
        if (kind === STAR || kind === ANY)
          work.push(state + 1)
        else if (kind === DIRS)
          work.push(state + 1, end + 1 + state)
      }
    }
    return [...seen].sort((x, y) => x - y)
  }

  const step = (states: number[], cls: number): number[] => {
    const next: number[] = []
    for (const state of states) {
      if (state < end) {
        const kind = kinds[state]
        if (kind === LIT) {
          if (codes[state] === SLASH ? cls === 0 : cls >= 2 && classCode[cls] === codes[state])
            next.push(state + 1)
        }
        else if (kind === ONE) {
          if (cls !== 0)
            next.push(state + 1)
        }
        else if (kind === STAR) {
          if (cls !== 0)
            next.push(state)
        }
        else if (kind === ANY) {
          next.push(state)
        }
      }
      else if (state > end) {
        next.push(state)
        if (cls === 0)
          next.push(state - end)
      }
    }
    return closure(next)
  }

  interface CachedState { states: number[], accepts: boolean, next: Int32Array }
  const cache: CachedState[] = []
  const ids = new Map<string, number>()
  const cached = (states: number[]): number => {
    const key = states.join(',')
    const known = ids.get(key)
    if (known !== undefined)
      return known
    if (cache.length >= maxCachedStates)
      return -1
    cache.push({ states, accepts: states.includes(end), next: new Int32Array(classCount).fill(-1) })
    ids.set(key, cache.length - 1)
    return cache.length - 1
  }
  const initial = closure([0])
  const start = cached(initial)

  return (target) => {
    let id = start
    let states = initial
    for (let i = 0; i < target.length; i++) {
      if (states.length === 0)
        return false
      const cls = charClass(target.charCodeAt(i))
      if (id >= 0) {
        const known = cache[id]!.next[cls]!
        if (known >= 0) {
          id = known
          states = cache[known]!.states
          continue
        }
        states = step(states, cls)
        const added = cached(states)
        cache[id]!.next[cls] = added
        id = added
      }
      else {
        states = step(states, cls)
        id = ids.get(states.join(',')) ?? -1
      }
    }
    return states.includes(end)
  }
}

function compilePattern(pattern: string): PathTest {
  const cached = compiledPatterns.get(pattern)
  if (cached) {
    // A Map keeps insertion order, so putting it back last marks it as the most recently used.
    compiledPatterns.delete(pattern)
    compiledPatterns.set(pattern, cached)
    return cached
  }
  const normalizedPattern = pattern.replaceAll('\\', '/')
  let test: PathTest
  if (!normalizedPattern.includes('*') && !normalizedPattern.includes('?')) {
    test = target => target === normalizedPattern
      || target.startsWith(`${normalizedPattern}/`)
      || target.includes(`/${normalizedPattern}/`)
      || target.endsWith(`/${normalizedPattern}`)
  }
  else {
    test = compileGlob(normalizedPattern)
  }
  if (compiledPatterns.size >= MAX_COMPILED_PATTERNS)
    compiledPatterns.delete(compiledPatterns.keys().next().value!)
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
    const exp = parseUtcMs(entry.expiresAt)
    if (Number.isFinite(exp) && exp <= nowMs)
      return false
  }
  return true
}
