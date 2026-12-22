import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { createEnrolmentToken, enrolHost } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'

/** Requests until the first 429, or -1 if none came within `max`. */
async function requestsUntilLimited(send: () => Promise<{ status: number }>, max: number): Promise<number> {
  for (let i = 0; i < max; i++) {
    const res = await send()
    if (res.status === 429)
      return i
    expect(res.status).toBeLessThan(400)
  }
  return -1
}

describe('rate limits that count the caller, not the address it shares', () => {
  beforeAll(async () => {
    await freshDatabase()
  })

  it('gives each host credential its own ingest budget, so a fleet behind one address is not limited as one', async () => {
    const credential = (name: string) => enrolHost({ token: createEnrolmentToken(name), name, platform: 'linux', role: 'server' }).credential
    const [first, second] = [credential('limit-heartbeat-a'), credential('limit-heartbeat-b')]
    const heartbeat = (bearer: string) => http.post('/api/ingest/heartbeat', { headers: { Authorization: `Bearer ${bearer}` }, body: {} })

    // Every test request comes from one address: the first host's 120 a minute are its own.
    expect(await requestsUntilLimited(() => heartbeat(first), 200)).toBe(120)
    expect((await heartbeat(second)).status).toBe(200)
    // Other endpoints keep their own budgets for the same host.
    expect((await http.get('/api/hosts/commands', { headers: { Authorization: `Bearer ${first}` } })).status).toBe(200)
  })

  it('gives each operator account its own budget for the operator API', async () => {
    const account = async (email: string) => {
      const user = await User.create({ name: 'Rate Limited Viewer', email, password: 'password-for-limits' }) as { id: number }
      if (!await findRole('viewer', 'web'))
        await createRole('viewer', 'web')
      await assignRole(user.id, 'viewer', 'web')
      return user
    }
    const [first, second] = [await account('limit-a@example.test'), await account('limit-b@example.test')]

    expect(await requestsUntilLimited(() => http.get('/api/operator/me', { actingAs: first }), 700)).toBe(600)
    const refused = await http.get('/api/operator/overview', { actingAs: first })
    expect(refused.status).toBe(429)
    expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0)
    expect((await http.get('/api/operator/me', { actingAs: second })).status).toBe(200)
  }, 60_000)

  it('limits the operator host routes outside /api/operator per account, and keeps their secrets out of caches', async () => {
    const operator = await User.create({ name: 'Rate Limited Operator', email: 'limit-op@example.test', password: 'password-for-limits' }) as { id: number }
    if (!await findRole('admin', 'web'))
      await createRole('admin', 'web')
    await assignRole(operator.id, 'admin', 'web')
    const { hostId } = enrolHost({ token: createEnrolmentToken('limit-rotate'), name: 'limit-rotate', platform: 'linux', role: 'server' })
    const minted = await http.post('/api/hosts/enrolment-tokens', { actingAs: operator, body: { label: 'limits' } })
    expect(minted.status).toBeLessThan(300)
    expect(minted.headers.get('cache-control')).toContain('no-store')
    const rotate = () => http.post(`/api/hosts/${hostId}/rotate`, { actingAs: operator })
    const limited = await requestsUntilLimited(rotate, 700)
    expect(limited).toBeGreaterThan(0)
    expect(limited).toBeLessThanOrEqual(600)
  }, 60_000)
})
