/**
 * Policies, their assignments, and the policy syncs a change sends to the hosts it governs.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. Every change
 * records an entry in the audit log (app/Guardian/audit.ts).
 */
import { HttpError } from '@stacksjs/error-handling'
import { raw } from '@stacksjs/query-builder'
import { diffPolicies, type GuardianPolicy, normalizePolicy, parsePolicy } from '../../../packages/core/src/policy'
import { HOST_PLATFORMS, HOST_ROLES } from '../../../packages/core/src/report'
import { recordAudit } from '../audit'
import { governingAssignment, POLICY_TARGET_TYPES, type PolicyTargetType } from '../ingest'
import { flag, jsonColumn } from '../rows'

/** List all policies and their host/role/platform assignments (P10.14). */
export function listPoliciesWithAssignments() {
  const policies = db.selectFrom('policies').selectAll().orderBy('id', 'asc').get() as Array<Record<string, unknown>>
  const assignments = db.selectFrom('policy_assignments').selectAll().get() as Array<Record<string, unknown>>

  return policies.map((p) => {
    const id = Number(p.id)
    return {
      id,
      name: String(p.name),
      description: p.description ? String(p.description) : null,
      surfaces: jsonColumn<string[]>(p.surfaces, []),
      exclusions: jsonColumn<string[]>(p.exclusions, []),
      failClosed: flag(p.fail_closed),
      limits: jsonColumn<Record<string, unknown>>(p.limits, {}),
      schedule: p.schedule ? String(p.schedule) : null,
      suppressions: jsonColumn<unknown[]>(p.suppressions, []),
      assignments: assignments
        .filter(a => Number(a.policy_id) === id)
        .map(a => ({
          id: Number(a.id),
          targetType: String(a.target_type),
          targetValue: String(a.target_value),
          assignedBy: a.assigned_by ? String(a.assigned_by) : null,
        })),
    }
  })
}

/** A policy sent in a request, or 422 naming everything wrong with it. */
export function policyFromRequest(raw: unknown): GuardianPolicy {
  try {
    return parsePolicy(raw)
  }
  catch (error) {
    throw new HttpError(422, error instanceof Error ? error.message : String(error))
  }
}

export function createPolicyRecord(raw: unknown, actor: string) {
  const parsed = policyFromRequest(raw)
  const existing = db.selectFrom('policies').select(['id']).where('name', '=', parsed.name).first()
  if (existing)
    throw new HttpError(409, `A policy named "${parsed.name}" already exists.`)

  const now = new Date().toISOString()
  db.insertInto('policies').values({
    name: parsed.name,
    description: parsed.description ?? null,
    surfaces: JSON.stringify(parsed.surfaces),
    exclusions: JSON.stringify(parsed.exclusions),
    fail_closed: parsed.failClosed,
    limits: JSON.stringify(parsed.limits),
    schedule: parsed.schedule,
    suppressions: JSON.stringify(parsed.suppressions),
    created_at: now,
    updated_at: now,
  }).execute()

  const created = db.selectFrom('policies').selectAll().where('name', '=', parsed.name).first() as Record<string, unknown>
  recordAudit({
    actor,
    action: 'policy.created',
    targetType: 'policy',
    targetId: Number(created.id),
    metadata: { name: parsed.name, failClosed: parsed.failClosed },
  })
  return listPoliciesWithAssignments().find(p => p.id === Number(created.id))!
}

export function diffPolicyRecord(policyId: number, nextRaw: unknown) {
  const current = listPoliciesWithAssignments().find(p => p.id === policyId)
  if (!current)
    throw new HttpError(404, 'Policy not found')
  // The stored policy is shown as it is, even one saved before a rule it now breaks, so it can
  // be corrected; the new one must be valid.
  const before = normalizePolicy(current)
  const after = policyFromRequest(nextRaw)
  return {
    before,
    after,
    changes: diffPolicies(before, after),
  }
}

/** Each active host's governing policy, or null when no assignment covers it. */
function governingPolicies(): Map<number, number | null> {
  const assignments = db.selectFrom('policy_assignments').selectAll().get() as Array<Record<string, unknown>>
  const hosts = db.selectFrom('hosts').selectAll().where('enrolment_state', '=', 'active').get() as Array<Record<string, unknown>>
  return new Map(hosts.map((h) => {
    const match = governingAssignment(h, assignments)
    return [Number(h.id), match ? Number(match.policy_id) : null]
  }))
}

/**
 * Queue a `policy_sync` for each host, so it fetches its policy again. A host that already has one
 * waiting gets no second: it fetches the policy as it stands when that one is delivered.
 */
function queuePolicySync(hostIds: Iterable<number>, actor: string, payload: Record<string, unknown>): number[] {
  const waiting = new Set((db.selectFrom('host_commands')
    .select(['host_id'])
    .where('kind', '=', 'policy_sync')
    .where('status', '=', 'pending')
    .get() as Array<{ host_id: unknown }>).map(r => Number(r.host_id)))
  const queued: number[] = []
  for (const hostId of hostIds) {
    if (waiting.has(hostId))
      continue
    HostCommand.create({
      hostId,
      kind: 'policy_sync',
      payload: JSON.stringify(payload),
      status: 'pending',
      issuedBy: actor,
      overrideSignature: false,
    })
    waiting.add(hostId)
    queued.push(hostId)
  }
  return queued
}

/** Run a change to assignments, then sync the hosts whose governing policy it changed. */
function reassigning(actor: string, policyId: number, change: () => void): number[] {
  const before = governingPolicies()
  change()
  const after = governingPolicies()
  const moved = [...after].filter(([hostId, governing]) => before.get(hostId) !== governing).map(([hostId]) => hostId)
  return queuePolicySync(moved, actor, { policyId })
}

function requirePolicy(policyId: number): Record<string, unknown> {
  const policy = db.selectFrom('policies').selectAll().where('id', '=', policyId).first() as Record<string, unknown> | undefined
  if (!policy)
    throw new HttpError(404, 'Policy not found')
  return policy
}

/** The target an assignment names, checked: an enrolled host's id, a role, a platform, or every host. */
function assignmentTarget(input: { targetType?: unknown, targetValue?: unknown }): { targetType: PolicyTargetType, targetValue: string } {
  const targetType = input.targetType as PolicyTargetType
  if (!POLICY_TARGET_TYPES.includes(targetType))
    throw new HttpError(422, `targetType must be one of ${POLICY_TARGET_TYPES.join(', ')}.`)
  if (targetType === 'all')
    return { targetType, targetValue: '*' }
  const targetValue = typeof input.targetValue === 'string' || typeof input.targetValue === 'number' ? String(input.targetValue).trim() : ''
  if (!targetValue)
    throw new HttpError(422, 'targetValue is required.')
  if (targetType === 'host') {
    const host = /^\d+$/.test(targetValue) ? db.selectFrom('hosts').select(['id']).where('id', '=', Number(targetValue)).first() : undefined
    if (!host)
      throw new HttpError(422, `No enrolled host has id "${targetValue}".`)
  }
  if (targetType === 'role' && !HOST_ROLES.includes(targetValue as typeof HOST_ROLES[number]))
    throw new HttpError(422, `role must be one of ${HOST_ROLES.join(', ')}.`)
  if (targetType === 'platform' && !HOST_PLATFORMS.includes(targetValue as typeof HOST_PLATFORMS[number]))
    throw new HttpError(422, `platform must be one of ${HOST_PLATFORMS.join(', ')}.`)
  return { targetType, targetValue }
}

/**
 * Save an edited policy and queue a sync to every host it governs. Renaming it onto another
 * policy's name is refused; an edit that changes nothing writes and syncs nothing.
 */
export function updatePolicyRecord(policyId: number, nextRaw: unknown, actor: string) {
  const { before, after, changes } = diffPolicyRecord(policyId, nextRaw)
  if (changes.length === 0)
    return { policy: listPoliciesWithAssignments().find(p => p.id === policyId)!, changes, syncedHosts: [] as number[] }
  if (after.name !== before.name) {
    const taken = db.selectFrom('policies').select(['id']).where('name', '=', after.name).first() as { id?: unknown } | undefined
    if (taken && Number(taken.id) !== policyId)
      throw new HttpError(409, `A policy named "${after.name}" already exists.`)
  }

  const now = new Date().toISOString()
  let syncedHosts: number[] = []
  db.transaction(() => {
    db.updateTable('policies')
      .set({
        name: after.name,
        description: after.description ?? null,
        surfaces: JSON.stringify(after.surfaces),
        exclusions: JSON.stringify(after.exclusions),
        fail_closed: after.failClosed,
        limits: JSON.stringify(after.limits),
        schedule: after.schedule,
        suppressions: JSON.stringify(after.suppressions),
        updated_at: now,
      })
      .where('id', '=', policyId)
      .execute()

    const governed = [...governingPolicies()].filter(([, governing]) => governing === policyId).map(([hostId]) => hostId)
    syncedHosts = queuePolicySync(governed, actor, { policyId })

    recordAudit({
      actor,
      action: 'policy.updated',
      targetType: 'policy',
      targetId: policyId,
      metadata: { changedFields: changes.map(c => c.field), previousName: before.name, syncedHosts: syncedHosts.length },
    })
  })
  return { policy: listPoliciesWithAssignments().find(p => p.id === policyId)!, changes, syncedHosts }
}

/**
 * Assign a policy to a host, a role, a platform or every host, replacing any policy that target
 * had, and sync the hosts whose governing policy that changes.
 */
export function assignPolicyRecord(policyId: number, input: { targetType?: unknown, targetValue?: unknown }, actor: string) {
  requirePolicy(policyId)
  const { targetType, targetValue } = assignmentTarget(input)

  const now = new Date().toISOString()
  db.transaction(() => {
    const syncedHosts = reassigning(actor, policyId, () => {
      const existing = db.selectFrom('policy_assignments')
        .selectAll()
        .where('target_type', '=', targetType)
        .where('target_value', '=', targetValue)
        .first() as { id?: number } | undefined
      if (existing?.id) {
        db.updateTable('policy_assignments')
          .set({ policy_id: policyId, assigned_by: actor, updated_at: now })
          .where('id', '=', existing.id)
          .execute()
      }
      else {
        db.insertInto('policy_assignments').values({
          policy_id: policyId,
          target_type: targetType,
          target_value: targetValue,
          assigned_by: actor,
          uuid: crypto.randomUUID(),
          created_at: now,
          updated_at: now,
        }).execute()
      }
    })

    recordAudit({
      actor,
      action: 'policy.assigned',
      targetType: 'policy',
      targetId: policyId,
      metadata: { targetType, targetValue, syncedHosts: syncedHosts.length },
    })
  })

  return listPoliciesWithAssignments().find(p => p.id === policyId)!
}

/** Remove one of a policy's assignments and sync the hosts that fall to another policy, or none. */
export function unassignPolicyRecord(policyId: number, assignmentId: number, actor: string) {
  requirePolicy(policyId)
  const assignment = db.selectFrom('policy_assignments').selectAll().where('id', '=', assignmentId).first() as Record<string, unknown> | undefined
  if (!assignment || Number(assignment.policy_id) !== policyId)
    throw new HttpError(404, 'This policy has no such assignment.')

  db.transaction(() => {
    const syncedHosts = reassigning(actor, policyId, () => {
      db.deleteFrom('policy_assignments').where('id', '=', assignmentId).execute()
    })
    recordAudit({
      actor,
      action: 'policy.unassigned',
      targetType: 'policy',
      targetId: policyId,
      metadata: { targetType: String(assignment.target_type), targetValue: String(assignment.target_value), syncedHosts: syncedHosts.length },
    })
  })

  return listPoliciesWithAssignments().find(p => p.id === policyId)!
}

/** Delete a policy that nothing is assigned to; one still assigned must be unassigned first. */
export function deletePolicyRecord(policyId: number, actor: string): { deleted: true, policyId: number } {
  const policy = requirePolicy(policyId)
  const assigned = db.selectFrom('policy_assignments').selectAll().where('policy_id', '=', policyId).get() as Array<Record<string, unknown>>
  if (assigned.length > 0) {
    const targets = assigned.map(a => `${String(a.target_type)} ${String(a.target_value)}`).join(', ')
    throw new HttpError(409, `Policy "${String(policy.name)}" is still assigned (${targets}); unassign it first.`)
  }
  db.transaction(() => {
    db.deleteFrom('policies').where('id', '=', policyId).execute()
    recordAudit({
      actor,
      action: 'policy.deleted',
      targetType: 'policy',
      targetId: policyId,
      metadata: { name: String(policy.name) },
    })
  })
  return { deleted: true, policyId }
}
