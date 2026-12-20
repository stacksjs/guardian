/**
 * Federated zig-waf fleet service (P10.15).
 *
 * zig-waf's controller stays the authority for WAF nodes, policies, and rollouts. Guardian maps
 * `WafNode.node_id` to `Host.nodeId` (the shared machine identity from WAF-49), reads live state
 * through the OpenAPI-generated client, and performs rollouts/rollbacks only on operator approval.
 */
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit } from './audit'
import { getSecretSetting, getSetting, tokenTravelsSafely } from './settings'
import { createPinnedFetch } from './outbound'
import { validateOutboundUrl } from './url-safety'
import {
  type WafDriftList,
  type WafEventPage,
  type WafExclusion,
  type WafExclusionRequest,
  type WafNode,
  type WafPolicyList,
  type WafPolicyPublication,
  type WafPolicyVersion,
  type WafRolloutState,
  type WafRotationDueList,
  ZigWafFleetClient,
} from './waf-client.generated'

export interface FederatedNodeView {
  nodeId: string
  hostname: string
  wafStatus: string
  wafVersion: string | null
  lastSeenAt: string | null
  guardianHost: {
    id: number
    name: string
    platform: string
    role: string
    enrolmentState: string
  } | null
}

export interface ControllerOverride {
  baseUrl?: string
  token?: string
  fetchImpl?: typeof fetch
  /** Per-request deadline; the generated client defaults to 15 seconds. */
  timeoutMs?: number
}

/**
 * Build a federated zig-waf client from Guardian settings or an explicit test override. The
 * token goes only over https or to this machine; a plain http controller elsewhere is refused
 * while a token is set rather than sent the token in the clear.
 */
export async function createFederatedWafClient(override: ControllerOverride = {}): Promise<ZigWafFleetClient | null> {
  const baseUrl = (override.baseUrl ?? getSetting('waf_controller_url')).trim()
  if (!baseUrl)
    return null
  validateOutboundUrl(baseUrl, { allowPrivateNetworks: true, fieldName: 'zig-waf controller URL' })
  const token = (override.token ?? await getSecretSetting('waf_controller_token')).trim() || undefined
  if (token && !tokenTravelsSafely(baseUrl))
    throw new HttpError(422, 'The zig-waf controller URL must use https:// while a controller token is set, so the token is never sent in the clear.')
  return new ZigWafFleetClient({
    baseUrl,
    token,
    ...(override.timeoutMs !== undefined ? { timeoutMs: override.timeoutMs } : {}),
    // The controller is usually on an internal network, so private ranges are
    // allowed; link-local and metadata addresses are not, whatever the
    // controller's name resolves to, and redirects are never followed.
    fetchImpl: override.fetchImpl ?? createPinnedFetch({
      policy: { allowPrivateNetworks: true },
      timeoutMs: override.timeoutMs ?? 15_000,
      maxResponseBytes: 8 * 1024 * 1024,
    }),
  })
}

async function requireClient(override: ControllerOverride = {}): Promise<ZigWafFleetClient> {
  const client = await createFederatedWafClient(override)
  if (!client)
    throw new HttpError(503, 'zig-waf controller URL is not configured in Guardian settings.')
  return client
}

/** Map zig-waf fleet nodes onto Guardian enrolled hosts using the shared `node_id`. */
export function mapNodesToGuardianHosts(wafNodes: readonly WafNode[]): FederatedNodeView[] {
  const hosts = db.selectFrom('hosts').selectAll().get() as Array<Record<string, unknown>>
  const byNodeId = new Map<string, Record<string, unknown>>()
  for (const h of hosts)
    byNodeId.set(String(h.node_id), h)

  return wafNodes.map((node) => {
    const match = byNodeId.get(node.node_id)
    return {
      nodeId: node.node_id,
      hostname: node.hostname ?? node.node_id,
      wafStatus: node.status ?? 'unknown',
      wafVersion: node.version ?? null,
      lastSeenAt: node.last_seen_at ?? null,
      guardianHost: match
        ? {
            id: Number(match.id),
            name: String(match.name),
            platform: String(match.platform),
            role: String(match.role),
            enrolmentState: String(match.enrolment_state),
          }
        : null,
    }
  })
}

export async function listFederatedNodes(override: ControllerOverride = {}): Promise<{
  configured: boolean
  nodes: FederatedNodeView[]
  error?: string
}> {
  const client = await createFederatedWafClient(override)
  if (!client)
    return { configured: false, nodes: [] }
  try {
    const list = await client.listNodes()
    return { configured: true, nodes: mapNodesToGuardianHosts(list.nodes ?? []) }
  }
  catch (err) {
    return { configured: true, nodes: [], error: err instanceof Error ? err.message : String(err) }
  }
}

export async function listControllerPolicies(override: ControllerOverride = {}): Promise<WafPolicyList> {
  return (await requireClient(override)).listPolicies()
}

export async function publishControllerPolicy(
  body: WafPolicyPublication,
  actor: string,
  reason: string,
  override: ControllerOverride = {},
): Promise<WafPolicyVersion> {
  const result = await (await requireClient(override)).publishPolicy(body)
  recordAudit({
    actor,
    action: 'waf.policy_published',
    targetType: 'waf_policy',
    targetId: body.name,
    reason,
    metadata: { version: result.version },
  })
  return result
}

export async function createControllerExclusion(
  policyName: string,
  body: WafExclusionRequest,
  actor: string,
  reason: string,
  override: ControllerOverride = {},
): Promise<WafExclusion> {
  const result = await (await requireClient(override)).addExclusion(policyName, body)
  recordAudit({
    actor,
    action: 'waf.exclusion_created',
    targetType: 'waf_policy',
    targetId: policyName,
    reason,
    metadata: { ruleId: body.rule_id },
  })
  return result
}

export async function getControllerRollout(policyName: string, override: ControllerOverride = {}): Promise<WafRolloutState> {
  return (await requireClient(override)).getRollout(policyName)
}

export async function advanceControllerRollout(
  policyName: string,
  actor: string,
  reason: string,
  payload: Record<string, unknown> = {},
  override: ControllerOverride = {},
): Promise<WafRolloutState> {
  const state = await (await requireClient(override)).advanceRollout(policyName, payload)
  recordAudit({
    actor,
    action: 'waf.rollout_advanced',
    targetType: 'waf_rollout',
    targetId: policyName,
    reason,
    metadata: { version: state.version, assigned: state.assigned, healthy: state.healthy },
  })
  return state
}

export async function listControllerDrift(policyName: string, override: ControllerOverride = {}): Promise<WafDriftList> {
  return (await requireClient(override)).listRolloutDrift(policyName)
}

export async function listControllerEvents(
  query: { limit?: number, cursor?: string, site?: string, action?: string } = {},
  override: ControllerOverride = {},
): Promise<WafEventPage> {
  return (await requireClient(override)).listEvents(query)
}

export async function listControllerCertificatesRotationDue(override: ControllerOverride = {}): Promise<WafRotationDueList> {
  return (await requireClient(override)).listCertificatesRotationDue()
}
