/**
 * Guardian adapter boundary for upstream zig-waf/console STX components (stacksjs/guardian#52).
 *
 * Renders the shared STX components synced from `zig-utils/zig-waf/console`
 * (`resources/components/waf-console/`) through `@stacksjs/stx` so Guardian and
 * embedded `zig-wafd` share one component implementation and CSS token sheet.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'
import { processDirectives } from '@stacksjs/stx'

export type SharedWafComponentName =
  | 'LiveEventStream'
  | 'TransactionDetail'
  | 'ExclusionWizard'
  | 'BlastRadiusPreview'
  | 'ReplayValidation'
  | 'RulesetEditor'
  | 'VersionDiff'
  | 'RolloutProgress'
  | 'FleetOverview'

const COMPONENT_DIR = path.resolve(process.cwd(), 'resources', 'components', 'waf-console')

export function getWafConsoleComponentPath(name: SharedWafComponentName): string {
  return path.join(COMPONENT_DIR, `${name}.stx`)
}

/** Return the shared light/dark CSS token stylesheet from zig-waf/console. */
export function getWafConsoleTokensCss(): string {
  return fs.readFileSync(path.join(COMPONENT_DIR, 'tokens.css'), 'utf8')
}

/**
 * Render an upstream zig-waf/console STX component with typed context props.
 * Strips the compile-time `<script server>` prop-interface header before directive
 * evaluation so host rendering matches zig-waf/console's own build pipeline.
 */
export async function renderWafConsoleComponent(
  name: SharedWafComponentName,
  props: Record<string, unknown>,
): Promise<string> {
  const filePath = getWafConsoleComponentPath(name)
  const raw = fs.readFileSync(filePath, 'utf8')
  const template = raw.replace(/^\s*<script\s+server>[\s\S]*?<\/script>\s*/i, '')
  const deps = new Set<string>()
  const rendered = await processDirectives(template, props, filePath, {} as never, deps)
  return rendered
    .replace(/<style data-stx-cloak>[\s\S]*?<\/style>\s*/gi, '')
    .replace(/<style data-css="generated">[\s\S]*?<\/style>\s*/gi, '')
    .trim()
}

export interface WafOverviewLike {
  sites: Array<{
    site: string
    mode: string
    paranoiaLevel: number
    inboundThreshold: number
    totalEvents: number
    blocked: number
    logged: number
    topRules: Array<{ ruleId: number, count: number, avgScore: number, samplePaths: string[] }>
  }>
  recentEvents: Array<{
    id?: number
    occurredAt: string
    site: string
    ruleId: number | null
    anomalyScore: number
    action: string
    method: string
    path: string
    clientIp: string | null
  }>
}

export interface FederatedFleetLike {
  configured: boolean
  error?: string
  nodes: Array<{
    nodeId: string
    hostname: string
    wafStatus: string
    wafVersion?: string | null
    lastSeenAt?: string | null
    guardianHost: { name: string } | null
  }>
}

export interface RenderedWafConsoleSections {
  tokensCss: string
  liveEventsHtml: string
  rulesetEditorHtml: string
  exclusionPreviewHtml: string
  fleetOverviewHtml: string
}

function scoreToSeverity(score: number): 'critical' | 'error' | 'warning' | 'notice' | 'info' {
  if (score >= 15)
    return 'critical'
  if (score >= 10)
    return 'error'
  if (score >= 5)
    return 'warning'
  return 'info'
}

/**
 * Adapt Guardian's WAF overview and federated fleet data into the exact prop shapes
 * consumed by upstream zig-waf/console STX components.
 */
export async function renderWafConsoleSections(
  wafData: WafOverviewLike,
  fleet: FederatedFleetLike,
): Promise<RenderedWafConsoleSections> {
  const eventsProps = {
    connected: true,
    paused: false,
    events: wafData.recentEvents.map(ev => ({
      occurredAt: ev.occurredAt,
      site: ev.site,
      nodeId: ev.site,
      severity: scoreToSeverity(ev.anomalyScore),
      ruleId: ev.ruleId,
      anomalyScore: ev.anomalyScore,
      action: ev.action,
      method: ev.method,
      uri: ev.path,
      clientIp: ev.clientIp ?? undefined,
    })),
  }

  const baselineLines = [
    '# Managed OWASP CRS 4.28 policy synchronized with zig-waf',
    `SecRuleEngine ${wafData.sites.some(s => s.mode === 'blocking') ? 'On' : 'DetectionOnly'}`,
    'SecRequestBodyAccess On',
    'SecRule FILES_TMPNAMES "@inspectFile guardian" "id:900810,phase:2,deny,status:403,log,msg:\'Malware detected by Guardian zav\'"',
  ]
  const rulesetProps = {
    policyName: 'crs-default',
    version: 1,
    ruleCount: 1,
    signed: true,
    valid: true,
    source: baselineLines.join('\n'),
    diagnostics: [],
  }

  const firstRule = wafData.sites[0]?.topRules[0]
  const blastProps = {
    risk: 'low',
    wouldSuppressCount: firstRule ? firstRule.count : 0,
    totalEvaluated: wafData.recentEvents.length,
    unaffectedCount: Math.max(0, wafData.recentEvents.length - (firstRule ? firstRule.count : 0)),
    warnings: [],
  }

  const activeCount = fleet.nodes.filter(n => n.wafStatus === 'active').length
  const fleetProps = {
    activeCount,
    retiredCount: Math.max(0, fleet.nodes.length - activeCount),
    nodes: fleet.nodes.map(n => ({
      node_id: n.nodeId,
      hostname: n.guardianHost ? `${n.hostname} (${n.guardianHost.name})` : n.hostname,
      version: n.wafVersion ?? '0.0.3',
      status: n.wafStatus,
      last_seen_at: n.lastSeenAt ?? null,
    })),
  }

  const [liveEventsHtml, rulesetEditorHtml, exclusionPreviewHtml, fleetOverviewHtml] = await Promise.all([
    renderWafConsoleComponent('LiveEventStream', eventsProps),
    renderWafConsoleComponent('RulesetEditor', rulesetProps),
    renderWafConsoleComponent('BlastRadiusPreview', blastProps),
    renderWafConsoleComponent('FleetOverview', fleetProps),
  ])

  return {
    tokensCss: getWafConsoleTokensCss(),
    liveEventsHtml,
    rulesetEditorHtml,
    exclusionPreviewHtml,
    fleetOverviewHtml,
  }
}
