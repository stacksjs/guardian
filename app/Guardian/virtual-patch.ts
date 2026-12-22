/**
 * CVE virtual-patch proposal, approval, rollout, and rollback engine (P10.09).
 *
 * When a host has a web-facing CVE exposure and serves sites through zig-waf, Guardian proposes a
 * virtual-patch SecRule (starting in detection mode). Proposals are never applied automatically:
 * an operator approves each rollout, which publishes a new version through the federated zig-waf
 * controller and records an immutable audit trail with rollback support.
 */
import { createHash } from 'node:crypto'
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit } from './audit'
import { escapeSecLang } from './waf-enforcement'
import type { ZigWafFleetClient } from './waf-client.generated'
import { type ControllerOverride, createFederatedWafClient } from './waf-federation'
import { flag } from './rows'
import { utcIso } from '../../packages/core/src/time'

export interface VirtualPatchTemplate {
  packages: string[]
  ruleKind: 'crs_enable' | 'custom_secrule'
  title: string
  /** The rule, under the id given: each patch gets its own, so a site's bundle never repeats one. */
  secRule: (ruleId: number, cveId: string, pkg: string) => string
}

/**
 * Guardian's virtual-patch rules take ids from this band, the lowest one free on the site, so
 * every rule in a site's bundle has its own id and the stored id is the one in the rule.
 */
const VPATCH_RULE_ID_FIRST = 108_100
const VPATCH_RULE_ID_LAST = 108_999

/** Starter set of web-facing virtual patch rules for common KEV and critical web stacks. */
const VIRTUAL_PATCH_TEMPLATES: readonly VirtualPatchTemplate[] = [
  {
    packages: ['nginx', 'openresty', 'caddy', 'apache2', 'httpd'],
    ruleKind: 'custom_secrule',
    title: 'Block HTTP request smuggling and path traversal headers',
    secRule: (ruleId, cveId, pkg) =>
      `SecRule REQUEST_URI|REQUEST_HEADERS "@rx (?:\\.\\./|%2e%2e|%00|transfer-encoding:\\s*chunked.*,\\s*chunked)" "id:${ruleId},phase:1,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['openssl', 'libssl', 'curl', 'libcurl'],
    ruleKind: 'crs_enable',
    title: 'Enforce strict protocol byte-range and header validation (CRS 920270)',
    secRule: (ruleId, cveId, pkg) =>
      `SecRule REQUEST_HEADERS_NAMES|REQUEST_HEADERS "@validateByteRange 9,10,13,32-126" "id:${ruleId},phase:1,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['next', 'express', 'fastify', 'koa', 'lodash', 'axios', 'hono'],
    ruleKind: 'custom_secrule',
    title: 'Detect prototype pollution, middleware bypass, and SSRF headers',
    secRule: (ruleId, cveId, pkg) =>
      `SecRule ARGS_NAMES|ARGS|REQUEST_HEADERS:x-middleware-subrequest "@rx (?:__proto__|constructor\\[prototype\\]|x-middleware-subrequest)" "id:${ruleId},phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['php', 'php-fpm', 'wordpress', 'laravel', 'symfony'],
    ruleKind: 'crs_enable',
    title: 'Detect PHP injection, wrapper abuse, and CGI argument injection',
    secRule: (ruleId, cveId, pkg) =>
      `SecRule ARGS|REQUEST_URI "@rx (?:php://|phar://|%ad-d\\s+allow_url_include|auto_prepend_file)" "id:${ruleId},phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['libxml2', 'expat', 'nokogiri', 'lxml', 'xerces'],
    ruleKind: 'custom_secrule',
    title: 'Detect XXE external entity declarations in XML request bodies',
    secRule: (ruleId, cveId, pkg) =>
      `SecRule REQUEST_BODY "@rx <!DOCTYPE[^>]*<!ENTITY" "id:${ruleId},phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['struts', 'spring', 'spring-core', 'tomcat', 'jetty', 'log4j'],
    ruleKind: 'custom_secrule',
    title: 'Detect OGNL, SpEL, and JNDI lookup exploit payloads',
    secRule: (ruleId, cveId, pkg) =>
      `SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "@rx (?:\\$\\{jndi:|class\\.module\\.classLoader|%\\{#[a-z]+)" "id:${ruleId},phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
]

const WEB_FACING_ECOSYSTEMS = new Set(['npm', 'pypi', 'go', 'cargo', 'dpkg', 'rpm', 'apk'])

function matchVirtualPatchTemplate(packageName: string): VirtualPatchTemplate | null {
  const lower = packageName.toLowerCase()
  return VIRTUAL_PATCH_TEMPLATES.find(t => t.packages.some(p => lower === p || lower.startsWith(`${p}-`) || lower.endsWith(`/${p}`))) ?? null
}

export interface VirtualPatchDto {
  id: number
  hostId: number
  cveId: string
  packageName: string
  site: string
  policyName: string
  policyVersion: string | null
  ruleKind: 'crs_enable' | 'custom_secrule'
  ruleId: number
  secRule: string
  mode: 'detection' | 'blocking'
  status: 'proposed' | 'approved' | 'rolled_out' | 'rolled_back' | 'rejected'
  approvedBy: string | null
  approvedAt: string | null
  rolledBackBy: string | null
  rolledBackAt: string | null
  reason: string | null
  createdAt: string | null
}

function rowToPatch(row: Record<string, unknown>): VirtualPatchDto {
  return {
    id: Number(row.id),
    hostId: Number(row.host_id),
    cveId: String(row.cve_id),
    packageName: String(row.package_name),
    site: String(row.site),
    policyName: String(row.policy_name),
    policyVersion: row.policy_version ? String(row.policy_version) : null,
    ruleKind: String(row.rule_kind) as 'crs_enable' | 'custom_secrule',
    ruleId: Number(row.rule_id),
    secRule: String(row.sec_rule),
    mode: String(row.mode ?? 'detection') as 'detection' | 'blocking',
    status: String(row.status ?? 'proposed') as VirtualPatchDto['status'],
    approvedBy: row.approved_by ? String(row.approved_by) : null,
    approvedAt: utcIso(row.approved_at),
    rolledBackBy: row.rolled_back_by ? String(row.rolled_back_by) : null,
    rolledBackAt: utcIso(row.rolled_back_at),
    reason: row.reason ? String(row.reason) : null,
    createdAt: utcIso(row.created_at),
  }
}

/** Determine sites served by a host from WAF events and graduation records. */
function sitesForHost(hostId: number): string[] {
  const sites = new Set<string>()
  const eventRows = db.selectFrom('waf_events').select(['site']).where('host_id', '=', hostId).get() as Array<{ site?: string }>
  for (const r of eventRows) {
    if (r.site)
      sites.add(String(r.site))
  }
  const gradRows = db.selectFrom('waf_graduations').select(['site']).where('host_id', '=', hostId).get() as Array<{ site?: string }>
  for (const r of gradRows) {
    if (r.site)
      sites.add(String(r.site))
  }
  return [...sites].sort()
}

/**
 * Generate detection-mode virtual-patch proposals for KEV or high/critical web-facing CVE
 * exposures on a host serving sites through zig-waf. Idempotent per (host, cveId, site).
 */
export function proposeVirtualPatchesForHost(hostId: number): VirtualPatchDto[] {
  if (!db.selectFrom('hosts').select(['id']).where('id', '=', hostId).first())
    throw new HttpError(404, 'Host not found')
  const sites = sitesForHost(hostId)
  if (sites.length === 0)
    return []

  const exposures = db.selectFrom('cve_exposures')
    .selectAll()
    .where('host_id', '=', hostId)
    .get() as Array<Record<string, unknown>>

  const created: VirtualPatchDto[] = []
  const now = new Date().toISOString()

  for (const exp of exposures) {
    const kev = flag(exp.kev)
    const severity = String(exp.severity ?? 'medium')
    const ecosystem = String(exp.ecosystem ?? '')
    const pkg = String(exp.package ?? '')
    const cveId = String(exp.cve_id ?? '')
    if (!kev && severity !== 'critical' && severity !== 'high')
      continue
    if (!WEB_FACING_ECOSYSTEMS.has(ecosystem))
      continue

    const template = matchVirtualPatchTemplate(pkg)
    if (!template && !kev)
      continue

    const ruleKind = template?.ruleKind ?? 'custom_secrule'

    for (const site of sites) {
      const existing = db.selectFrom('virtual_patches')
        .selectAll()
        .where('host_id', '=', hostId)
        .where('cve_id', '=', cveId)
        .where('site', '=', site)
        .first() as Record<string, unknown> | undefined
      if (existing) {
        created.push(rowToPatch(existing))
        continue
      }

      const ruleId = freeRuleId(site)
      const secRule = template
        ? template.secRule(ruleId, cveId, pkg)
        : `SecRule REQUEST_URI|ARGS "@rx (?:\\.\\./|<script|union\\s+select)" "id:${ruleId},phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian KEV detection rule for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`
      db.insertInto('virtual_patches').values({
        host_id: hostId,
        cve_id: cveId,
        package_name: pkg,
        site,
        policy_name: sitePolicyName(site),
        policy_version: null,
        rule_kind: ruleKind,
        rule_id: ruleId,
        sec_rule: secRule,
        mode: 'detection',
        status: 'proposed',
        reason: template?.title ?? `KEV mitigation for ${cveId}`,
        uuid: crypto.randomUUID(),
        created_at: now,
        updated_at: now,
      }).execute()

      const inserted = db.selectFrom('virtual_patches')
        .selectAll()
        .where('host_id', '=', hostId)
        .where('cve_id', '=', cveId)
        .where('site', '=', site)
        .first() as Record<string, unknown>
      created.push(rowToPatch(inserted))
    }
  }

  return created
}

/**
 * The name of the site's zig-waf policy, one per site, holding every virtual patch rolled out to
 * it. Two sites never share one: the readable part drops characters and length, so a digest of
 * the whole name follows it.
 *
 * A site that already has a published policy keeps its name, whatever it was called, or the nodes
 * would run both. Of two sites an older Guardian published under one name, the first keeps it.
 */
function sitePolicyName(site: string): string {
  const published = db.selectFrom('virtual_patches')
    .select(['site', 'policy_name'])
    .whereNotNull('policy_version')
    .orderBy('id', 'asc')
    .get() as Array<{ site: unknown, policy_name: unknown }>
  const owner = new Map<string, string>()
  for (const row of published) {
    if (!owner.has(String(row.policy_name)))
      owner.set(String(row.policy_name), String(row.site))
  }
  for (const [name, holder] of owner) {
    if (holder === site)
      return name
  }
  const readable = site.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 80)
  return `site-${readable}-${createHash('sha256').update(site).digest('hex').slice(0, 12)}`
}

/** Patches that hold a rule id on their site: any not rolled back or rejected. */
const LIVE_PATCH_STATUSES = ['proposed', 'approved', 'rolled_out'] as const

function freeRuleId(site: string): number {
  const taken = new Set((db.selectFrom('virtual_patches')
    .select(['rule_id'])
    .where('site', '=', site)
    .where('status', 'in', [...LIVE_PATCH_STATUSES])
    .get() as Array<{ rule_id: unknown }>).map(r => Number(r.rule_id)))
  return lowestFreeRuleId(site, taken)
}

function lowestFreeRuleId(site: string, taken: ReadonlySet<number>): number {
  for (let id = VPATCH_RULE_ID_FIRST; id <= VPATCH_RULE_ID_LAST; id++) {
    if (!taken.has(id))
      return id
  }
  throw new HttpError(409, `Site "${site}" has no free virtual-patch rule id left; roll back or reject patches it no longer needs.`)
}

/** The id a rule's own text carries, or null when it carries none. */
function ruleTextId(secRule: string): number | null {
  const match = secRule.match(/"id:(\d+),/)
  return match ? Number(match[1]) : null
}

/**
 * Give each of a site's live patches its own rule id, the same in its row and in its rule. Patches
 * proposed by an older Guardian all carry one id in their text and another in their row, so a
 * bundle of two of them repeated an id. Patches that are already right keep theirs.
 */
function repairRuleIds(site: string): void {
  const rows = db.selectFrom('virtual_patches')
    .selectAll()
    .where('site', '=', site)
    .where('status', 'in', [...LIVE_PATCH_STATUSES])
    .orderBy('id', 'asc')
    .get() as Array<Record<string, unknown>>
  const taken = new Set<number>()
  const wrong = rows.map(rowToPatch).filter((patch) => {
    const right = patch.ruleId >= VPATCH_RULE_ID_FIRST && patch.ruleId <= VPATCH_RULE_ID_LAST
      && ruleTextId(patch.secRule) === patch.ruleId && !taken.has(patch.ruleId)
    if (right)
      taken.add(patch.ruleId)
    return !right
  })
  for (const patch of wrong) {
    const ruleId = lowestFreeRuleId(site, taken)
    taken.add(ruleId)
    db.updateTable('virtual_patches')
      .set({ rule_id: ruleId, sec_rule: patch.secRule.replace(/"id:\d+,/, `"id:${ruleId},`), updated_at: new Date().toISOString() })
      .where('id', '=', patch.id)
      .execute()
  }
}

/** The SecLang bundle for a site: its rolled-out patches, in rule id order. */
function siteBundle(site: string, patches: VirtualPatchDto[]): string {
  const ordered = [...patches].sort((a, b) => a.ruleId - b.ruleId)
  const seen = new Map<number, VirtualPatchDto>()
  for (const patch of ordered) {
    const clash = seen.get(patch.ruleId)
    if (clash)
      throw new HttpError(409, `Virtual patches ${clash.id} and ${patch.id} on ${site} share rule id ${patch.ruleId}; roll one back before publishing.`)
    seen.set(patch.ruleId, patch)
  }
  const lines = [`# Guardian virtual patches for ${escapeSecLang(site)}: ${ordered.length} rule(s)`]
  for (const patch of ordered)
    lines.push(`# ${escapeSecLang(patch.cveId)} (${escapeSecLang(patch.packageName)})`, patch.secRule)
  return `${lines.join('\n')}\n`
}

/** The zig-waf node ids of the enrolled hosts that serve a site. */
function nodesServingSite(site: string, alsoHostId: number): string[] {
  const hostIds = new Set<number>([alsoHostId])
  for (const r of db.selectFrom('waf_events').select(['host_id']).where('site', '=', site).get() as Array<{ host_id: unknown }>)
    hostIds.add(Number(r.host_id))
  for (const r of db.selectFrom('waf_graduations').select(['host_id']).where('site', '=', site).get() as Array<{ host_id: unknown }>) {
    if (r.host_id)
      hostIds.add(Number(r.host_id))
  }
  const hosts = db.selectFrom('hosts').select(['node_id', 'enrolment_state']).where('id', 'in', [...hostIds]).get() as Array<{ node_id: unknown, enrolment_state: unknown }>
  return hosts.filter(h => h.node_id && String(h.enrolment_state ?? 'active') !== 'revoked').map(h => String(h.node_id)).sort()
}

/**
 * Publish the site's bundle as its policy's next version and assign it to the nodes serving the
 * site. A version is immutable on the controller, so the number is one past the latest.
 */
async function publishSiteBundle(client: ZigWafFleetClient, site: string, patches: VirtualPatchDto[], hostId: number): Promise<{ policyName: string, policyVersion: string }> {
  const name = sitePolicyName(site)
  const content = siteBundle(site, patches)
  const nodeIds = nodesServingSite(site, hostId)
  if (nodeIds.length === 0)
    throw new HttpError(409, `No enrolled zig-waf node serves ${site}, so there is nowhere to roll the patch out.`)
  const { policies } = await client.listPolicies()
  const latest = Number(policies.find(p => p.name === name)?.latest_version ?? 0)
  const published = await client.publishPolicy({ name, version: (Number.isInteger(latest) && latest > 0 ? latest : 0) + 1, content })
  await client.assignRollout(name, { version: Number(published.version), node_ids: nodeIds })
  if (patches.length > 0)
    db.updateTable('virtual_patches').set({ policy_name: name }).where('id', 'in', patches.map(p => p.id)).execute()
  return { policyName: name, policyVersion: String(published.version) }
}

function rolledOutOnSite(site: string): VirtualPatchDto[] {
  const rows = db.selectFrom('virtual_patches').selectAll().where('site', '=', site).where('status', '=', 'rolled_out').get() as Array<Record<string, unknown>>
  return rows.map(rowToPatch)
}

/** The operator's own reason for a rollout or rollback, which the audit log keeps. */
function operatorReason(reason: unknown, action: string): string {
  const text = typeof reason === 'string' ? reason.trim() : ''
  if (!text)
    throw new HttpError(422, `A reason is required to ${action} a virtual patch.`)
  if (text.length > 1000)
    throw new HttpError(422, 'The reason must be at most 1000 characters.')
  return text
}

async function requireController(override: ControllerOverride): Promise<ZigWafFleetClient> {
  const client = await createFederatedWafClient(override)
  if (!client)
    throw new HttpError(503, 'No zig-waf controller is configured, so a virtual patch cannot be rolled out or back.')
  return client
}

/** List all virtual patches, newest first. */
export function listVirtualPatches(filter: { cveId?: string, hostId?: number, status?: string } = {}): VirtualPatchDto[] {
  let query = db.selectFrom('virtual_patches').selectAll()
  if (filter.cveId)
    query = query.where('cve_id', '=', filter.cveId)
  if (filter.hostId)
    query = query.where('host_id', '=', filter.hostId)
  if (filter.status)
    query = query.where('status', '=', filter.status)
  const rows = query.orderBy('id', 'desc').get() as Array<Record<string, unknown>>
  return rows.map(rowToPatch)
}

/**
 * Operator approves and rolls out a proposed virtual patch in detection mode: the site's policy
 * is published on the zig-waf controller as a new version holding this patch and every other one
 * rolled out to the site, and assigned to the nodes that serve it. Refused when no controller is
 * configured, since nothing would then be rolled out.
 */
export async function approveVirtualPatch(
  patchId: number,
  actor: string,
  reason: unknown,
  override: ControllerOverride = {},
): Promise<VirtualPatchDto> {
  const why = operatorReason(reason, 'roll out')
  const row = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown> | undefined
  if (!row)
    throw new HttpError(404, 'Virtual patch proposal not found')
  const patch = rowToPatch(row)
  if (patch.status === 'rolled_out')
    return patch
  if (patch.status !== 'proposed' && patch.status !== 'approved')
    throw new HttpError(409, `Virtual patch ${patchId} is ${patch.status.replace('_', ' ')} and cannot be rolled out.`)

  // The site's policy carries every patch rolled out to it: publishing this one alone would
  // replace the others.
  const client = await requireController(override)
  repairRuleIds(patch.site)
  const own = rowToPatch(db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown>)
  const { policyName, policyVersion } = await publishSiteBundle(client, patch.site, [...rolledOutOnSite(patch.site), own], patch.hostId)

  const now = new Date().toISOString()
  db.updateTable('virtual_patches')
    .set({
      policy_name: policyName,
      policy_version: policyVersion,
      status: 'rolled_out',
      mode: 'detection',
      approved_by: actor,
      approved_at: now,
      reason: why,
      updated_at: now,
    })
    .where('id', '=', patchId)
    .execute()

  recordAudit({
    actor,
    action: 'virtual_patch.rolled_out',
    targetType: 'virtual_patch',
    targetId: patchId,
    reason: why,
    metadata: { cveId: patch.cveId, site: patch.site, policyName, policyVersion },
  })

  const updated = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown>
  return rowToPatch(updated)
}

/** Operator rolls back a rolled-out virtual patch by republishing its site's policy without it. */
export async function rollbackVirtualPatch(
  patchId: number,
  actor: string,
  reason: unknown,
  override: ControllerOverride = {},
): Promise<VirtualPatchDto> {
  const why = operatorReason(reason, 'roll back')
  const row = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown> | undefined
  if (!row)
    throw new HttpError(404, 'Virtual patch not found')
  const patch = rowToPatch(row)
  if (patch.status !== 'rolled_out')
    throw new HttpError(409, `Virtual patch ${patchId} is ${patch.status.replace('_', ' ')}, not rolled out.`)

  // Rolling back one patch republishes the site's bundle without it, so the site's other
  // patches stay in force.
  const client = await requireController(override)
  repairRuleIds(patch.site)
  const remaining = rolledOutOnSite(patch.site).filter(p => p.id !== patch.id)
  const { policyName, policyVersion } = await publishSiteBundle(client, patch.site, remaining, patch.hostId)

  const now = new Date().toISOString()
  db.updateTable('virtual_patches')
    .set({
      status: 'rolled_back',
      policy_name: policyName,
      policy_version: policyVersion,
      rolled_back_by: actor,
      rolled_back_at: now,
      reason: why,
      updated_at: now,
    })
    .where('id', '=', patchId)
    .execute()

  recordAudit({
    actor,
    action: 'virtual_patch.rolled_back',
    targetType: 'virtual_patch',
    targetId: patchId,
    reason: why,
    metadata: { cveId: patch.cveId, site: patch.site, policyName, policyVersion },
  })

  const updated = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown>
  return rowToPatch(updated)
}
