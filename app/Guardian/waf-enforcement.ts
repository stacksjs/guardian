/**
 * WAF detection-to-enforcement workflow (P10.11).
 *
 * Turns logged false-positive events into validated `WafRuleExclusion` entries, renders
 * deterministic SecLang and reviewed `config/security.ts` patches (never mutating a deployed
 * box directly), and enforces a strict 4-gate checklist before an operator can graduate a site
 * from detection mode to blocking mode.
 */
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit } from './audit'
import { isWafSite } from './ingest'
import { parseUtcMs } from './risk-score'

export type WafMode = 'off' | 'detection' | 'blocking'
export type ParanoiaLevel = 1 | 2 | 3 | 4

export interface WafRuleExclusion {
  ruleId: number
  pathPattern?: string
  reason: string
}

export interface WafSiteConfig {
  mode?: WafMode
  paranoiaLevel?: ParanoiaLevel
  inboundThreshold?: number
  outboundThreshold?: number
  maxBodyBytes?: number
  rejectOversizedBody?: boolean
  exclusions?: WafRuleExclusion[]
  customRules?: string[]
  auditLogPath?: string
  blockStatus?: number
}

/**
 * Escape a value for a SecLang double-quoted argument, matching ts-cloud `protection/waf.ts`.
 */
export function escapeSecLang(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]+/g, ' ')
}

/** A regex that matches exactly `path`: every metacharacter escaped, both ends anchored. */
export function exactPathPattern(path: string): string {
  return `^${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`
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

/** Validate a wizard-produced exclusion before rendering or storing it. */
export function validateExclusion(input: Partial<WafRuleExclusion>): { valid: true, exclusion: WafRuleExclusion } | { valid: false, error: string } {
  const ruleId = Number(input.ruleId)
  if (!Number.isInteger(ruleId) || ruleId <= 0 || ruleId > 9_999_999)
    return { valid: false, error: 'ruleId must be a positive integer.' }
  const reason = typeof input.reason === 'string' ? input.reason.trim() : ''
  if (reason.length < 4 || reason.length > 500)
    return { valid: false, error: 'reason is required (4 to 500 characters) so exclusions can be audited.' }
  const pathPattern = typeof input.pathPattern === 'string' && input.pathPattern.trim()
    ? input.pathPattern.trim()
    : undefined
  if (pathPattern !== undefined && !isSafePattern(pathPattern))
    return { valid: false, error: 'pathPattern is not a safe regular expression.' }
  return { valid: true, exclusion: { ruleId, pathPattern, reason } }
}

/**
 * Deterministic SecLang renderer compatible with `ts-cloud`'s `renderWafConfig` and `zig-waf validate`.
 */
export function renderWafConfig(config: WafSiteConfig = {}): { config: string, warnings: string[], mode: WafMode } {
  const mode: WafMode = config.mode ?? 'detection'
  const paranoia: ParanoiaLevel = config.paranoiaLevel ?? 1
  const inbound = config.inboundThreshold ?? 5
  const outbound = config.outboundThreshold ?? 4
  const maxBody = config.maxBodyBytes ?? 13_107_200
  const rejectOversized = config.rejectOversizedBody !== false
  const blockStatus = config.blockStatus ?? 403
  const warnings: string[] = []

  if (mode === 'blocking' && paranoia >= 3)
    warnings.push(`Paranoia level ${paranoia} can block legitimate traffic until tuned in detection mode.`)

  const lines: string[] = [
    '# Managed by Guardian / ts-cloud. Apply via reviewed config change.',
    `# Mode: ${mode}. Paranoia level: ${paranoia}.`,
    '',
  ]

  if (mode === 'off') {
    lines.push('SecRuleEngine Off', '')
    return { config: `${lines.join('\n')}\n`, warnings, mode }
  }

  lines.push(
    `SecRuleEngine ${mode === 'blocking' ? 'On' : 'DetectionOnly'}`,
    'SecRequestBodyAccess On',
    'SecResponseBodyAccess Off',
    `SecRequestBodyLimit ${maxBody}`,
    `SecRequestBodyNoFilesLimit ${Math.min(maxBody, 131_072)}`,
    `SecRequestBodyLimitAction ${rejectOversized ? 'Reject' : 'ProcessPartial'}`,
    'SecRequestBodyInMemoryLimit 131072',
    `SecAuditEngine ${mode === 'blocking' ? 'RelevantOnly' : 'On'}`,
    'SecAuditLogParts ABIJDEFHZ',
    `SecAuditLog ${escapeSecLang(config.auditLogPath ?? '/var/log/ts-cloud/waf-audit.log')}`,
    'SecAuditLogType Serial',
    'SecAuditLogFormat OCSF',
    `SecDefaultAction "phase:1,log,auditlog,${mode === 'blocking' ? `deny,status:${blockStatus}` : 'pass'}"`,
    '',
    '# CRS anomaly scoring setup.',
    `SecAction "id:900000,phase:1,pass,nolog,t:none,setvar:tx.paranoia_level=${paranoia}"`,
    `SecAction "id:900001,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=${inbound}"`,
    `SecAction "id:900002,phase:1,pass,nolog,t:none,setvar:tx.outbound_anomaly_score_threshold=${outbound}"`,
    'SecAction "id:900003,phase:1,pass,nolog,t:none,setvar:tx.critical_anomaly_score=5,setvar:tx.error_anomaly_score=4,setvar:tx.warning_anomaly_score=3,setvar:tx.notice_anomaly_score=2"',
    'SecAction "id:900004,phase:1,pass,nolog,t:none,setvar:tx.anomaly_score=0"',
    '',
  )

  let exclusionId = 101_000
  for (const raw of config.exclusions ?? []) {
    const checked = validateExclusion(raw)
    if (!checked.valid) {
      warnings.push(`Exclusion for rule ${raw.ruleId} skipped: ${checked.error}`)
      continue
    }
    const ex = checked.exclusion
    lines.push(`# ${escapeSecLang(ex.reason)}`)
    if (ex.pathPattern) {
      lines.push(
        `SecRule REQUEST_URI "@rx ${escapeSecLang(ex.pathPattern)}" "id:${exclusionId},phase:1,pass,nolog,ctl:ruleRemoveById=${ex.ruleId}"`,
      )
      exclusionId++
    }
    else {
      lines.push(`SecRuleRemoveById ${ex.ruleId}`)
    }
    lines.push('')
  }

  let customId = 109_000
  for (const rule of config.customRules ?? []) {
    lines.push(`# Operator-supplied rule ${customId}.`, rule.trim(), '')
    customId++
  }

  if (mode === 'blocking') {
    lines.push(
      '# Blocking decision on accumulated inbound anomaly score.',
      `SecRule TX:ANOMALY_SCORE "@ge %{tx.inbound_anomaly_score_threshold}" "id:949110,phase:2,deny,status:${blockStatus},log,msg:'Inbound anomaly score exceeded (total: %{tx.anomaly_score})'"`,
      '',
    )
  }

  return { config: `${lines.join('\n')}\n`, warnings, mode }
}

/** Check whether a given request path and ruleId is excluded by an exclusion list. */
export function isEventExcluded(ruleId: number | null, requestPath: string, exclusions: readonly WafRuleExclusion[]): boolean {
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

/**
 * Generate a reviewable `config/security.ts` diff patch + PR description for adding exclusions.
 * Guardian never edits a deployed box directly.
 */
export function renderExclusionConfigPatch(input: {
  site: string
  mode: WafMode
  paranoiaLevel: ParanoiaLevel
  exclusions: readonly WafRuleExclusion[]
}): {
  filePath: string
  securityTsSnippet: string
  seclangPreview: string
  prTitle: string
  prBody: string
} {
  const formattedExclusions = input.exclusions.map((ex) => {
    const parts = [`      ruleId: ${ex.ruleId},`]
    if (ex.pathPattern)
      parts.push(`      pathPattern: ${JSON.stringify(ex.pathPattern)},`)
    parts.push(`      reason: ${JSON.stringify(ex.reason)},`)
    return `    {\n${parts.join('\n')}\n    }`
  }).join(',\n')

  // Ingest takes only host names as sites; one stored before that is shown quoted, its line
  // breaks and other controls escaped, so it cannot end the comment line or the title.
  const site = isWafSite(input.site) ? input.site : JSON.stringify(input.site)
  const securityTsSnippet = `// config/security.ts (waf section for ${site})
waf: {
  mode: '${input.mode}',
  paranoiaLevel: ${input.paranoiaLevel},
  exclusions: [
${formattedExclusions}
  ],
},`

  const rendered = renderWafConfig({
    mode: input.mode,
    paranoiaLevel: input.paranoiaLevel,
    exclusions: [...input.exclusions],
  })

  return {
    filePath: 'config/security.ts',
    securityTsSnippet,
    seclangPreview: rendered.config,
    prTitle: `chore(waf): update rule exclusions for ${site}`,
    prBody: [
      `Updates \`config/security.ts\` WAF exclusions for \`${site}\` (${input.exclusions.length} active exclusion(s)).`,
      '',
      'All path patterns passed `isSafePattern` and `escapeSecLang` validation.',
      'Mode remains unchanged until the operator completes the graduation checklist.',
    ].join('\n'),
  }
}

export interface GraduationChecklistItem {
  id: 'crs_gates' | 'detection_days' | 'fp_rate' | 'exclusions_reviewed'
  label: string
  passed: boolean
  detail: string
}

export interface GraduationEvaluation {
  site: string
  mode: WafMode
  eligible: boolean
  daysInDetection: number
  items: GraduationChecklistItem[]
}

export interface WafGraduationRecord {
  id: number
  site: string
  hostId: number | null
  mode: WafMode
  paranoiaLevel: ParanoiaLevel
  inboundThreshold: number
  outboundThreshold: number
  detectionStartedAt: string | null
  crsGatesPassed: boolean
  fpRate: number
  maxFpRate: number
  minDetectionDays: number
  exclusions: WafRuleExclusion[]
  exclusionsReviewed: boolean
  graduatedBy: string | null
  graduatedAt: string | null
  rollbackReason: string | null
}

function rowToGraduation(row: Record<string, unknown>): WafGraduationRecord {
  let exclusions: WafRuleExclusion[] = []
  if (row.exclusions) {
    try {
      const parsed = typeof row.exclusions === 'string' ? JSON.parse(row.exclusions) : row.exclusions
      if (Array.isArray(parsed))
        exclusions = parsed as WafRuleExclusion[]
    }
    catch {
      exclusions = []
    }
  }
  return {
    id: Number(row.id),
    site: String(row.site),
    hostId: row.host_id ? Number(row.host_id) : null,
    mode: String(row.mode ?? 'detection') as WafMode,
    paranoiaLevel: (Number(row.paranoia_level ?? 1) as ParanoiaLevel),
    inboundThreshold: Number(row.inbound_threshold ?? 5),
    outboundThreshold: Number(row.outbound_threshold ?? 4),
    detectionStartedAt: row.detection_started_at ? String(row.detection_started_at) : null,
    crsGatesPassed: row.crs_gates_passed === true || row.crs_gates_passed === 1,
    fpRate: Number(row.fp_rate ?? 0),
    maxFpRate: Number(row.max_fp_rate ?? 0.01),
    minDetectionDays: Number(row.min_detection_days ?? 7),
    exclusions,
    exclusionsReviewed: row.exclusions_reviewed === true || row.exclusions_reviewed === 1,
    graduatedBy: row.graduated_by ? String(row.graduated_by) : null,
    graduatedAt: row.graduated_at ? String(row.graduated_at) : null,
    rollbackReason: row.rollback_reason ? String(row.rollback_reason) : null,
  }
}

/**
 * The program's floor for graduating to blocking: at least this long in detection mode, and a
 * false-positive rate no higher than this. An operator may hold a site to a stricter bar, never
 * a looser one, so the four gates cannot be talked down to nothing.
 */
export const GRADUATION_MIN_DETECTION_DAYS = 7
export const GRADUATION_MAX_FP_RATE = 0.01

/** Evaluate all 4 mandatory graduation gates for a site. */
export function evaluateGraduationChecklist(record: WafGraduationRecord, nowMs = Date.now()): GraduationEvaluation {
  const startedMs = parseUtcMs(record.detectionStartedAt)
  const daysInDetection = Number.isFinite(startedMs)
    ? Math.max(0, Math.floor((nowMs - startedMs) / 86_400_000))
    : 0
  // Rows saved before the floor was enforced are held to it all the same.
  const minDetectionDays = Math.max(record.minDetectionDays, GRADUATION_MIN_DETECTION_DAYS)
  const maxFpRate = Math.min(record.maxFpRate, GRADUATION_MAX_FP_RATE)

  const items: GraduationChecklistItem[] = [
    {
      id: 'crs_gates',
      label: 'CRS compatibility gates green',
      passed: record.crsGatesPassed,
      detail: record.crsGatesPassed ? 'Passed' : 'Pending CRS compatibility verification',
    },
    {
      id: 'detection_days',
      label: `At least ${minDetectionDays} day(s) in detection mode`,
      passed: daysInDetection >= minDetectionDays,
      detail: `${daysInDetection} of ${minDetectionDays} day(s) completed`,
    },
    {
      id: 'fp_rate',
      label: `False-positive rate at or below ${(maxFpRate * 100).toFixed(2)}%`,
      passed: record.fpRate <= maxFpRate,
      detail: `Current false-positive rate is ${(record.fpRate * 100).toFixed(2)}%`,
    },
    {
      id: 'exclusions_reviewed',
      label: 'All rule exclusions reviewed',
      passed: record.exclusionsReviewed,
      detail: record.exclusionsReviewed
        ? `${record.exclusions.length} exclusion(s) reviewed`
        : 'Exclusions have not been marked reviewed',
    },
  ]

  return {
    site: record.site,
    mode: record.mode,
    eligible: items.every(i => i.passed),
    daysInDetection,
    items,
  }
}

/** When Guardian first recorded an event for `site`, by its own clock, or null if it never has. */
function siteFirstRecordedAt(site: string): string | null {
  const first = db.selectFrom('waf_events').select(['created_at']).where('site', '=', site).orderBy('id', 'asc').first() as { created_at?: unknown } | undefined
  return first?.created_at ? String(first.created_at) : null
}

/** The detection-mode settings every site starts with, its clock running from its first event. */
function defaultGraduationRow(site: string, hostId: number | null, detectionStartedAt: string | null, now: string): Record<string, unknown> {
  return {
    site,
    host_id: hostId,
    mode: 'detection',
    paranoia_level: 1,
    inbound_threshold: 5,
    outbound_threshold: 4,
    detection_started_at: detectionStartedAt,
    crs_gates_passed: false,
    fp_rate: 0,
    max_fp_rate: 0.01,
    min_detection_days: 7,
    exclusions: '[]',
    exclusions_reviewed: false,
    created_at: now,
    updated_at: now,
  }
}

/**
 * A site's graduation as it stands: its saved record, or, for a site no operator has changed yet,
 * the detection-mode default it has until then (with id 0). Reading writes nothing, so a host's
 * reports and an operator's page views cannot fill the table with site names.
 */
export function siteGraduation(site: string): WafGraduationRecord {
  const existing = db.selectFrom('waf_graduations').selectAll().where('site', '=', site).first() as Record<string, unknown> | undefined
  if (existing)
    return rowToGraduation(existing)
  const now = new Date().toISOString()
  return rowToGraduation({ id: 0, ...defaultGraduationRow(site, null, siteFirstRecordedAt(site), now) })
}

/**
 * A site's saved graduation record, saved from the default the first time it is changed. Only a
 * site Guardian has recorded WAF events for can be saved this way; any other name is a 404. Two
 * concurrent first changes save one row: the unique site index keeps the first.
 */
export function getOrCreateSiteGraduation(site: string, hostId: number | null = null): WafGraduationRecord {
  const existing = db.selectFrom('waf_graduations').selectAll().where('site', '=', site).first() as Record<string, unknown> | undefined
  if (existing)
    return rowToGraduation(existing)

  const firstRecordedAt = siteFirstRecordedAt(site)
  if (!firstRecordedAt)
    throw new HttpError(404, `No WAF events have been recorded for site ${site}.`)
  db.insertOrIgnore('waf_graduations', { ...defaultGraduationRow(site, hostId, firstRecordedAt, new Date().toISOString()), uuid: crypto.randomUUID() })
  const created = db.selectFrom('waf_graduations').selectAll().where('site', '=', site).first() as Record<string, unknown>
  return rowToGraduation(created)
}

/** Add a validated exclusion to a site and return the updated record plus reviewed config patch. */
export function addSiteExclusion(
  site: string,
  input: Partial<WafRuleExclusion>,
  actor: string,
): {
  record: WafGraduationRecord
  patch: ReturnType<typeof renderExclusionConfigPatch>
} {
  const checked = validateExclusion(input)
  if (!checked.valid)
    throw new HttpError(422, checked.error)

  const record = getOrCreateSiteGraduation(site)
  const nextExclusions = [...record.exclusions, checked.exclusion]
  const now = new Date().toISOString()
  db.updateTable('waf_graduations')
    .set({
      exclusions: JSON.stringify(nextExclusions),
      exclusions_reviewed: false,
      updated_at: now,
    })
    .where('id', '=', record.id)
    .execute()

  recordAudit({
    actor,
    action: 'waf.exclusion_added',
    targetType: 'waf_site',
    targetId: site,
    reason: checked.exclusion.reason,
    metadata: { ruleId: checked.exclusion.ruleId, pathPattern: checked.exclusion.pathPattern ?? null },
  })

  const updated = getOrCreateSiteGraduation(site)
  const patch = renderExclusionConfigPatch({
    site,
    mode: updated.mode,
    paranoiaLevel: updated.paranoiaLevel,
    exclusions: updated.exclusions,
  })
  return { record: updated, patch }
}

/**
 * Update checklist inputs (CRS gates, FP rate, stricter thresholds, exclusions reviewed) for a
 * site. The detection clock is not among them: it starts when Guardian first tracks the site and
 * restarts on rollback, so it cannot be set back to skip the waiting period.
 */
export function updateSiteGraduationChecks(
  site: string,
  updates: {
    crsGatesPassed?: boolean
    fpRate?: number
    maxFpRate?: number
    minDetectionDays?: number
    exclusionsReviewed?: boolean
    paranoiaLevel?: ParanoiaLevel
    inboundThreshold?: number
    outboundThreshold?: number
  },
  actor: string,
): WafGraduationRecord {
  if ('detectionStartedAt' in updates)
    throw new HttpError(422, 'The detection clock cannot be set: it runs from when the site entered detection mode.')
  const rate = (value: unknown, field: string) => {
    if (value !== undefined && (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1))
      throw new HttpError(422, `${field} must be a number from 0 to 1.`)
  }
  rate(updates.fpRate, 'fpRate')
  rate(updates.maxFpRate, 'maxFpRate')
  if (updates.maxFpRate !== undefined && updates.maxFpRate > GRADUATION_MAX_FP_RATE)
    throw new HttpError(422, `maxFpRate cannot be above ${GRADUATION_MAX_FP_RATE}: a site can be held to a stricter bar, not a looser one.`)
  if (updates.minDetectionDays !== undefined && (!Number.isInteger(updates.minDetectionDays) || updates.minDetectionDays < GRADUATION_MIN_DETECTION_DAYS || updates.minDetectionDays > 365))
    throw new HttpError(422, `minDetectionDays must be a whole number from ${GRADUATION_MIN_DETECTION_DAYS} to 365.`)

  const record = getOrCreateSiteGraduation(site)
  const now = new Date().toISOString()
  db.updateTable('waf_graduations')
    .set({
      crs_gates_passed: updates.crsGatesPassed ?? record.crsGatesPassed,
      fp_rate: updates.fpRate ?? record.fpRate,
      max_fp_rate: updates.maxFpRate ?? record.maxFpRate,
      min_detection_days: updates.minDetectionDays ?? record.minDetectionDays,
      exclusions_reviewed: updates.exclusionsReviewed ?? record.exclusionsReviewed,
      paranoia_level: updates.paranoiaLevel ?? record.paranoiaLevel,
      inbound_threshold: updates.inboundThreshold ?? record.inboundThreshold,
      outbound_threshold: updates.outboundThreshold ?? record.outboundThreshold,
      updated_at: now,
    })
    .where('id', '=', record.id)
    .execute()

  recordAudit({
    actor,
    action: 'waf.checklist_updated',
    targetType: 'waf_site',
    targetId: site,
    metadata: updates,
  })
  return getOrCreateSiteGraduation(site)
}

/**
 * Graduate a site from detection to blocking mode. Refuses with 422 unless every checklist item
 * passes and the operator records a reason. Never runs automatically.
 */
export function graduateSiteToBlocking(site: string, actor: string, reason: string, nowMs = Date.now()): WafGraduationRecord {
  const trimmedReason = reason.trim()
  if (trimmedReason.length < 4)
    throw new HttpError(422, 'A reason is required to graduate a site to blocking mode.')

  const record = getOrCreateSiteGraduation(site)
  if (record.mode === 'blocking')
    throw new HttpError(409, `Site "${site}" is already in blocking mode.`)
  const evaluation = evaluateGraduationChecklist(record, nowMs)
  if (!evaluation.eligible) {
    const failed = evaluation.items.filter(i => !i.passed).map(i => i.label).join('; ')
    throw new HttpError(422, `Site "${site}" is not eligible for blocking mode: ${failed}`)
  }

  const now = new Date(nowMs).toISOString()
  db.updateTable('waf_graduations')
    .set({
      mode: 'blocking',
      graduated_by: actor,
      graduated_at: now,
      rollback_reason: null,
      updated_at: now,
    })
    .where('id', '=', record.id)
    .execute()

  recordAudit({
    actor,
    action: 'waf.graduated_to_blocking',
    targetType: 'waf_site',
    targetId: site,
    reason: trimmedReason,
    metadata: { daysInDetection: evaluation.daysInDetection, fpRate: record.fpRate, exclusions: record.exclusions.length },
  })
  return getOrCreateSiteGraduation(site)
}

/**
 * Roll a site back from blocking to detection mode with an audited reason. The detection clock
 * starts again: whatever made blocking go wrong has to be watched for a full period before the
 * site can graduate a second time.
 */
export function rollbackSiteToDetection(site: string, actor: string, reason: string, nowMs = Date.now()): WafGraduationRecord {
  const trimmedReason = reason.trim()
  if (trimmedReason.length < 4)
    throw new HttpError(422, 'A reason is required to roll back a site to detection mode.')

  const record = getOrCreateSiteGraduation(site)
  if (record.mode !== 'blocking')
    throw new HttpError(409, `Site "${site}" is not in blocking mode.`)
  const now = new Date(nowMs).toISOString()
  db.updateTable('waf_graduations')
    .set({
      mode: 'detection',
      rollback_reason: trimmedReason,
      detection_started_at: now,
      graduated_by: null,
      graduated_at: null,
      updated_at: now,
    })
    .where('id', '=', record.id)
    .execute()

  recordAudit({
    actor,
    action: 'waf.rolled_back_to_detection',
    targetType: 'waf_site',
    targetId: site,
    reason: trimmedReason,
  })
  return getOrCreateSiteGraduation(site)
}
