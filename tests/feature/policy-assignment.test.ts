import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { authenticateHost, createEnrolmentToken, enrolHost, resolveHostPolicy } from '../../app/Guardian/ingest'
import { assignPolicyRecord, createPolicyRecord, deletePolicyRecord, listPoliciesWithAssignments, unassignPolicyRecord, updatePolicyRecord } from '../../app/Guardian/operator/policies'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'
const actor = 'ops@example.test'

function enrol(name: string, platform: 'linux' | 'macos', role: 'server' | 'desktop') {
  const enrolled = enrolHost({ token: createEnrolmentToken(name, 1), name, platform, role })
  return { id: enrolled.hostId, row: authenticateHost(enrolled.credential)! }
}

/** Hosts with a policy_sync waiting, then mark every command delivered so the next step starts clean. */
function syncedSinceLastLook(): number[] {
  const pending = db.selectFrom('host_commands').selectAll().where('kind', '=', 'policy_sync').where('status', '=', 'pending').get() as Array<Record<string, unknown>>
  db.updateTable('host_commands').set({ status: 'completed' }).where('kind', '=', 'policy_sync').execute()
  return pending.map(c => Number(c.host_id)).sort((a, b) => a - b)
}

function policy(name: string, exclusions: string[] = []) {
  return { name, surfaces: ['uploads'], exclusions, failClosed: true, schedule: null }
}

function assignmentId(policyId: number, targetType: string): number {
  return listPoliciesWithAssignments().find(p => p.id === policyId)!.assignments.find(a => a.targetType === targetType)!.id
}

describe('assigning, editing and deleting policies', () => {
  let server: ReturnType<typeof enrol>
  let desktop: ReturnType<typeof enrol>
  let baseline: number
  let desktops: number

  beforeAll(async () => {
    await freshDatabase()
    server = enrol('policy-server', 'linux', 'server')
    desktop = enrol('policy-desktop', 'macos', 'desktop')
    baseline = createPolicyRecord(policy('baseline'), actor).id
    desktops = createPolicyRecord(policy('desktops'), actor).id
  })

  const governing = (host: ReturnType<typeof enrol>) => resolveHostPolicy(host.row).policy?.name ?? null

  it('syncs exactly the hosts whose policy an assignment changes', () => {
    assignPolicyRecord(baseline, { targetType: 'all' }, actor)
    expect(syncedSinceLastLook()).toEqual([server.id, desktop.id])

    assignPolicyRecord(desktops, { targetType: 'role', targetValue: 'desktop' }, actor)
    expect(governing(desktop)).toBe('desktops')
    expect(syncedSinceLastLook()).toEqual([desktop.id])

    // The server's policy is the same whichever assignment names it, so it is not told to sync.
    assignPolicyRecord(baseline, { targetType: 'role', targetValue: 'server' }, actor)
    expect(syncedSinceLastLook()).toEqual([])
  })

  it('refuses a target that names nothing', () => {
    expect(() => assignPolicyRecord(baseline, { targetType: 'group', targetValue: 'x' }, actor)).toThrow('targetType must be one of')
    expect(() => assignPolicyRecord(baseline, { targetType: 'role', targetValue: 'admin' }, actor)).toThrow('role must be one of')
    expect(() => assignPolicyRecord(baseline, { targetType: 'platform', targetValue: 'beos' }, actor)).toThrow('platform must be one of')
    expect(() => assignPolicyRecord(baseline, { targetType: 'host', targetValue: '999999' }, actor)).toThrow('No enrolled host')
    expect(() => assignPolicyRecord(baseline, { targetType: 'host', targetValue: 'policy-server' }, actor)).toThrow('No enrolled host')
    expect(() => assignPolicyRecord(999_999, { targetType: 'all' }, actor)).toThrow('Policy not found')
  })

  it('syncs the hosts a policy governs when it is edited, once while one is waiting, and not for no change', () => {
    const edited = updatePolicyRecord(desktops, policy('desktops', ['/Users/*/Downloads/*.tmp']), actor)
    expect(edited.changes.map(c => c.field)).toEqual(['exclusions'])
    expect(edited.syncedHosts).toEqual([desktop.id])

    // A second edit before the host has collected the first sync adds no second command.
    expect(updatePolicyRecord(desktops, policy('desktops', ['/tmp/*']), actor).syncedHosts).toEqual([])
    expect(syncedSinceLastLook()).toEqual([desktop.id])

    expect(updatePolicyRecord(desktops, policy('desktops', ['/tmp/*']), actor)).toMatchObject({ changes: [], syncedHosts: [] })
    expect(syncedSinceLastLook()).toEqual([])
  })

  it('refuses an invalid policy with 422, and lets one stored before a rule be seen and corrected', () => {
    const refused = (() => {
      try {
        createPolicyRecord({ ...policy('bad'), suppressions: [{ findingKey: 'k', reason: 'r', expiresAt: 'soon' }] }, actor)
      }
      catch (error) {
        return error as { status?: number, message?: string }
      }
    })()
    expect(refused?.status).toBe(422)
    expect(refused?.message).toContain('suppressions[0].expiresAt must be an ISO 8601 date or date and time')

    // Saved before expiries were checked: the edit that fixes it goes through, showing the old one.
    const legacy = createPolicyRecord(policy('legacy'), actor).id
    db.updateTable('policies').set({ suppressions: JSON.stringify([{ findingKey: 'k', reason: 'r', expiresAt: 'soon' }]) }).where('id', '=', legacy).execute()
    const fixed = updatePolicyRecord(legacy, { ...policy('legacy'), suppressions: [{ findingKey: 'k', reason: 'r', expiresAt: '2099-01-01T00:00:00Z' }] }, actor)
    expect(fixed.changes.map(c => c.field)).toEqual(['suppressions'])
    expect(fixed.changes[0]!.before).toEqual([{ findingKey: 'k', reason: 'r', expiresAt: 'soon' }])
    deletePolicyRecord(legacy, actor)
  })

  it('refuses to rename a policy onto another one\'s name', () => {
    expect(() => updatePolicyRecord(desktops, policy('baseline'), actor)).toThrow('A policy named "baseline" already exists.')
  })

  it('unassigns, syncing the hosts that fall back, and deletes only what nothing is assigned to', () => {
    unassignPolicyRecord(desktops, assignmentId(desktops, 'role'), actor)
    expect(governing(desktop)).toBe('baseline')
    expect(syncedSinceLastLook()).toEqual([desktop.id])
    expect(() => unassignPolicyRecord(desktops, assignmentId(baseline, 'all'), actor)).toThrow('no such assignment')

    expect(() => deletePolicyRecord(baseline, actor)).toThrow(/still assigned \(.*all \*.*\); unassign it first/)
    expect(deletePolicyRecord(desktops, actor)).toEqual({ deleted: true, policyId: desktops })
    expect(() => deletePolicyRecord(desktops, actor)).toThrow('Policy not found')

    unassignPolicyRecord(baseline, assignmentId(baseline, 'role'), actor)
    expect(syncedSinceLastLook()).toEqual([])
    unassignPolicyRecord(baseline, assignmentId(baseline, 'all'), actor)
    expect(governing(server)).toBeNull()
    expect(syncedSinceLastLook()).toEqual([server.id, desktop.id])
  })
})

describe.skipIf(onPostgres)('policy routes', () => {
  const role = config.auth?.adminRole === false ? null : { name: config.auth?.adminRole?.name ?? 'admin', guard: config.auth?.adminRole?.guard ?? 'web' }
  let operator: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'Policy Operator', email: 'policy-ops@example.com', password: 'Correct-horse-9-battery' }) as { id: number }
    if (role) {
      if (!await findRole(role.name, role.guard))
        await createRole(role.name, role.guard)
      await assignRole(operator.id, role.name, role.guard)
    }
  })

  it('renames onto a taken name as a conflict, and removes assignments and policies over HTTP', async () => {
    const created = async (name: string) => (await (await http.post('/api/operator/policies', { actingAs: operator, body: policy(name) })).json<{ policy: { id: number } }>()).policy.id
    const first = await created('first')
    const second = await created('second')

    expect((await http.put(`/api/operator/policies/${second}`, { actingAs: operator, body: policy('first') })).status).toBe(409)

    const assigned = await http.post(`/api/operator/policies/${second}/assign`, { actingAs: operator, body: { targetType: 'platform', targetValue: 'linux' } })
    expect(assigned.status).toBe(200)
    const assignment = (await assigned.json<{ policy: { assignments: Array<{ id: number }> } }>()).policy.assignments[0]!.id

    expect((await http.delete(`/api/operator/policies/${second}`, { actingAs: operator })).status).toBe(409)
    expect((await http.delete(`/api/operator/policies/${second}/assignments/${assignment}`, { actingAs: operator })).status).toBe(200)
    expect((await http.delete(`/api/operator/policies/${second}`, { actingAs: operator })).status).toBe(200)
    expect((await http.delete(`/api/operator/policies/${first}`, { actingAs: operator })).status).toBe(200)
    expect((await http.get('/api/operator/policies', { actingAs: operator })).json<{ policies: unknown[] }>()).resolves.toEqual({ policies: [] })
  })
})
