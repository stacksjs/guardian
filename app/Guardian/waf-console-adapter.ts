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
import { formatDateTime } from '../../resources/functions/format'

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

function getWafConsoleComponentPath(name: SharedWafComponentName): string {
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
  fleetOverviewHtml: string
}

/**
 * Render the shared components whose every prop Guardian actually knows. The live event stream,
 * ruleset editor and blast radius preview are not among them: Guardian holds recorded events, not
 * a stream; it generates a site's ruleset for a reviewed change rather than editing a signed one;
 * and an exclusion's impact depends on the candidate the operator is still typing. The WAF page
 * draws those itself, from Guardian's own data.
 */
export async function renderWafConsoleSections(fleet: FederatedFleetLike): Promise<RenderedWafConsoleSections> {
  const activeCount = fleet.nodes.filter(n => n.wafStatus === 'active').length
  const fleetProps = {
    activeCount,
    retiredCount: Math.max(0, fleet.nodes.length - activeCount),
    nodes: fleet.nodes.map(n => ({
      node_id: n.nodeId,
      hostname: n.guardianHost ? `${n.hostname} (${n.guardianHost.name})` : n.hostname,
      version: n.wafVersion || 'unknown',
      status: n.wafStatus,
      // The component writes this as it is given.
      last_seen_at: n.lastSeenAt ? formatDateTime(n.lastSeenAt) : null,
    })),
  }

  return {
    tokensCss: getWafConsoleTokensCss(),
    fleetOverviewHtml: await renderWafConsoleComponent('FleetOverview', fleetProps),
  }
}
