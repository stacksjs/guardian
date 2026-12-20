/**
 * What a WAF rule exclusion matches, worked out the same way on the server, which records the
 * exclusion, and in the dashboard, which previews it before it is recorded. Nothing here reads
 * the database, so the dashboard can bundle it.
 */

export interface WafRuleExclusion {
  ruleId: number
  pathPattern?: string
  reason: string
}

/**
 * Validate a regex pattern for SecLang `@rx`, rejecting catastrophic backtracking and syntax
 * errors, matching ts-cloud `protection/waf.ts`.
 */
export function isSafePattern(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > 1000)
    return false
  if (/\([^)]*[+*]\)[+*]/.test(pattern))
    return false
  if (/\[[^\]]*\][+*]\{/.test(pattern))
    return false
  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern)
    return true
  }
  catch {
    return false
  }
}

/** Check whether a given request path and ruleId is excluded by an exclusion list. */
export function isEventExcluded(ruleId: number | null, requestPath: string, exclusions: ReadonlyArray<Pick<WafRuleExclusion, 'ruleId' | 'pathPattern'>>): boolean {
  if (ruleId === null)
    return false
  for (const ex of exclusions) {
    if (ex.ruleId !== ruleId)
      continue
    if (!ex.pathPattern)
      return true
    if (isSafePattern(ex.pathPattern) && new RegExp(ex.pathPattern).test(requestPath))
      return true
  }
  return false
}

/** One recorded WAF event, as much of it as an exclusion is matched against. */
export interface WafExclusionSample {
  site: string
  ruleId: number | null
  path: string
  action: string
}

export type ExclusionImpact =
  | { status: 'incomplete' }
  | { status: 'invalid', reason: string }
  | { status: 'ready', siteEvents: number, matched: number, blocked: number }

/**
 * What an exclusion not yet recorded would have done to the recorded events of its site: how
 * many it would have let through without the rule, and how many of those the WAF had blocked.
 */
export function exclusionImpact(
  samples: readonly WafExclusionSample[],
  candidate: { site: string, ruleId: string, pathPattern: string },
): ExclusionImpact {
  const site = candidate.site.trim()
  const ruleText = candidate.ruleId.trim()
  if (!site || !ruleText)
    return { status: 'incomplete' }
  const ruleId = Number(ruleText)
  if (!Number.isInteger(ruleId) || ruleId <= 0 || ruleId > 9_999_999)
    return { status: 'invalid', reason: 'The rule ID must be a whole number from 1 to 9999999.' }
  const pathPattern = candidate.pathPattern.trim()
  if (pathPattern && !isSafePattern(pathPattern))
    return { status: 'invalid', reason: 'The path pattern is not a safe regular expression, so it would be refused.' }

  const exclusion = [{ ruleId, pathPattern: pathPattern || undefined }]
  let siteEvents = 0
  let matched = 0
  let blocked = 0
  for (const sample of samples) {
    if (sample.site !== site)
      continue
    siteEvents++
    if (!isEventExcluded(sample.ruleId, sample.path, exclusion))
      continue
    matched++
    if (sample.action === 'blocked')
      blocked++
  }
  return { status: 'ready', siteEvents, matched, blocked }
}
