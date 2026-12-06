/**
 * CVE virtual-patch proposal, approval, rollout, and rollback engine (P10.09).
 *
 * When a host has a web-facing CVE exposure and serves sites through zig-waf, Guardian proposes a
 * virtual-patch SecRule (starting in detection mode). Proposals are never applied automatically:
 * an operator approves each rollout, which publishes a new version through the federated zig-waf
 * controller and records an immutable audit trail with rollback support.
 */
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit } from './audit'
import { escapeSecLang } from './waf-enforcement'
import { type ControllerOverride, createFederatedWafClient } from './waf-federation'

export interface VirtualPatchTemplate {
  packages: string[]
  ruleKind: 'crs_enable' | 'custom_secrule'
  ruleId: number
  title: string
  secRule: (cveId: string, pkg: string) => string
}

/** Starter set of web-facing virtual patch rules for common KEV and critical web stacks. */
export const VIRTUAL_PATCH_TEMPLATES: readonly VirtualPatchTemplate[] = [
  {
    packages: ['nginx', 'openresty', 'caddy', 'apache2', 'httpd'],
    ruleKind: 'custom_secrule',
    ruleId: 108_100,
    title: 'Block HTTP request smuggling and path traversal headers',
    secRule: (cveId, pkg) =>
      `SecRule REQUEST_URI|REQUEST_HEADERS "@rx (?:\\.\\./|%2e%2e|%00|transfer-encoding:\\s*chunked.*,\\s*chunked)" "id:108100,phase:1,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['openssl', 'libssl', 'curl', 'libcurl'],
    ruleKind: 'crs_enable',
    ruleId: 920_270,
    title: 'Enforce strict protocol byte-range and header validation (CRS 920270)',
    secRule: (cveId, pkg) =>
      `SecRule REQUEST_HEADERS_NAMES|REQUEST_HEADERS "@validateByteRange 9,10,13,32-126" "id:108101,phase:1,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['next', 'express', 'fastify', 'koa', 'lodash', 'axios', 'hono'],
    ruleKind: 'custom_secrule',
    ruleId: 108_102,
    title: 'Detect prototype pollution, middleware bypass, and SSRF headers',
    secRule: (cveId, pkg) =>
      `SecRule ARGS_NAMES|ARGS|REQUEST_HEADERS:x-middleware-subrequest "@rx (?:__proto__|constructor\\[prototype\\]|x-middleware-subrequest)" "id:108102,phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['php', 'php-fpm', 'wordpress', 'laravel', 'symfony'],
    ruleKind: 'crs_enable',
    ruleId: 933_100,
    title: 'Detect PHP injection, wrapper abuse, and CGI argument injection',
    secRule: (cveId, pkg) =>
      `SecRule ARGS|REQUEST_URI "@rx (?:php://|phar://|%ad-d\\s+allow_url_include|auto_prepend_file)" "id:108103,phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['libxml2', 'expat', 'nokogiri', 'lxml', 'xerces'],
    ruleKind: 'custom_secrule',
    ruleId: 108_104,
    title: 'Detect XXE external entity declarations in XML request bodies',
    secRule: (cveId, pkg) =>
      `SecRule REQUEST_BODY "@rx <!DOCTYPE[^>]*<!ENTITY" "id:108104,phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
  {
    packages: ['struts', 'spring', 'spring-core', 'tomcat', 'jetty', 'log4j'],
    ruleKind: 'custom_secrule',
    ruleId: 108_105,
    title: 'Detect OGNL, SpEL, and JNDI lookup exploit payloads',
    secRule: (cveId, pkg) =>
      `SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "@rx (?:\\$\\{jndi:|class\\.module\\.classLoader|%\\{#[a-z]+)" "id:108105,phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian virtual patch for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`,
  },
]

export const WEB_FACING_ECOSYSTEMS = new Set(['npm', 'pypi', 'go', 'cargo', 'dpkg', 'rpm', 'apk'])

export function matchVirtualPatchTemplate(packageName: string): VirtualPatchTemplate | null {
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
    approvedAt: row.approved_at ? String(row.approved_at) : null,
    rolledBackBy: row.rolled_back_by ? String(row.rolled_back_by) : null,
    rolledBackAt: row.rolled_back_at ? String(row.rolled_back_at) : null,
    reason: row.reason ? String(row.reason) : null,
    createdAt: row.created_at ? String(row.created_at) : null,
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
    const kev = exp.kev === true || exp.kev === 1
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
    const ruleId = template?.ruleId ?? (108_200 + (Math.abs(hashSimple(cveId)) % 700))
    const secRule = template
      ? template.secRule(cveId, pkg)
      : `SecRule REQUEST_URI|ARGS "@rx (?:\\.\\./|<script|union\\s+select)" "id:${ruleId},phase:2,pass,log,auditlog,tag:'guardian-vpatch',tag:'${escapeSecLang(cveId)}',msg:'Guardian KEV detection rule for ${escapeSecLang(cveId)} (${escapeSecLang(pkg)})'"`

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

      const policyName = `site-${site.replace(/[^a-z0-9-]/gi, '-').toLowerCase()}`
      db.insertInto('virtual_patches').values({
        host_id: hostId,
        cve_id: cveId,
        package_name: pkg,
        site,
        policy_name: policyName,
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

function hashSimple(input: string): number {
  let h = 0
  for (let i = 0; i < input.length; i++)
    h = ((h << 5) - h + input.charCodeAt(i)) | 0
  return h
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
 * Operator approves and rolls out a proposed virtual patch in detection mode.
 * If a zig-waf fleet controller is configured (or injected in tests), publishes the rule as a new
 * policy version and advances the rollout.
 */
export async function approveVirtualPatch(
  patchId: number,
  actor: string,
  reason: string,
  override: ControllerOverride = {},
): Promise<VirtualPatchDto> {
  const row = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown> | undefined
  if (!row)
    throw new HttpError(404, 'Virtual patch proposal not found')
  const patch = rowToPatch(row)
  if (patch.status === 'rolled_out')
    return patch

  let policyVersion = patch.policyVersion ?? `vpatch-${patch.cveId.toLowerCase()}-${Date.now()}`
  const client = createFederatedWafClient(override)
  if (client) {
    const published = await client.publishPolicy({
      name: patch.policyName,
      source: patch.secRule,
      description: `Guardian virtual patch for ${patch.cveId} (${patch.packageName}) in detection mode`,
    } as never)
    policyVersion = String(published.version ?? policyVersion)
    await client.advanceRollout(patch.policyName, { version: policyVersion })
  }

  const now = new Date().toISOString()
  db.updateTable('virtual_patches')
    .set({
      policy_version: policyVersion,
      status: 'rolled_out',
      mode: 'detection',
      approved_by: actor,
      approved_at: now,
      reason: reason.trim() || patch.reason,
      updated_at: now,
    })
    .where('id', '=', patchId)
    .execute()

  recordAudit({
    actor,
    action: 'virtual_patch.rolled_out',
    targetType: 'virtual_patch',
    targetId: patchId,
    reason,
    metadata: { cveId: patch.cveId, site: patch.site, policyName: patch.policyName, policyVersion },
  })

  const updated = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown>
  return rowToPatch(updated)
}

/** Operator rolls back a virtual patch, reverting its policy on the zig-waf controller if configured. */
export async function rollbackVirtualPatch(
  patchId: number,
  actor: string,
  reason: string,
  override: ControllerOverride = {},
): Promise<VirtualPatchDto> {
  const row = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown> | undefined
  if (!row)
    throw new HttpError(404, 'Virtual patch not found')
  const patch = rowToPatch(row)

  const client = createFederatedWafClient(override)
  if (client) {
    await client.advanceRollout(patch.policyName, {
      action: 'rollback',
      previousVersion: patch.policyVersion,
      reason,
    })
  }

  const now = new Date().toISOString()
  db.updateTable('virtual_patches')
    .set({
      status: 'rolled_back',
      rolled_back_by: actor,
      rolled_back_at: now,
      reason: reason.trim() || patch.reason,
      updated_at: now,
    })
    .where('id', '=', patchId)
    .execute()

  recordAudit({
    actor,
    action: 'virtual_patch.rolled_back',
    targetType: 'virtual_patch',
    targetId: patchId,
    reason,
    metadata: { cveId: patch.cveId, site: patch.site, policyName: patch.policyName, policyVersion: patch.policyVersion },
  })

  const updated = db.selectFrom('virtual_patches').selectAll().where('id', '=', patchId).first() as Record<string, unknown>
  return rowToPatch(updated)
}
