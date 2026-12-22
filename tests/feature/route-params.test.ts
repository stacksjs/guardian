import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { createEnrolmentToken, enrolHost, ingestWafEvents } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'

describe('path and body ids and names', () => {
  let operator: { id: number }
  let hostId: number

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'Param Operator', email: 'params@example.test', password: 'password-for-params' }) as { id: number }
    if (!await findRole('admin', 'web'))
      await createRole('admin', 'web')
    await assignRole(operator.id, 'admin', 'web')
    hostId = enrolHost({ token: createEnrolmentToken('params'), name: 'params-edge', platform: 'linux', role: 'server', nodeId: 'params-node' }).hostId
    ingestWafEvents(Host.find(hostId)!, [{ eventId: 'params-1', occurredAt: new Date().toISOString(), site: 'shop.example', ruleId: 941100, anomalyScore: 5, action: 'logged', clientIp: '198.51.100.9', method: 'GET', path: '/', messages: [] }])
  })

  it('reads an id written as digits and nothing else, and names nothing otherwise', async () => {
    expect((await http.get(`/api/operator/hosts/${hostId}`, { actingAs: operator })).status).toBe(200)
    for (const id of ['abc', `${hostId}.0`, `-${hostId}`, `${hostId}e0`, `0x${hostId.toString(16)}`, `0${hostId}`, '99999999999999999999']) {
      const res = await http.get(`/api/operator/hosts/${id}`, { actingAs: operator })
      expect({ id, status: res.status }).toEqual({ id, status: 404 })
      expect((await res.json() as { message: string }).message).toBe('Host not found')
    }
    expect((await http.post(`/api/hosts/${hostId}e0/rotate`, { actingAs: operator })).status).toBe(404)
    expect((await http.get(`/api/operator/hosts/${hostId}/commands?limit=lots`, { actingAs: operator })).status).toBe(422)
  })

  it('takes a site name as the router decoded it, once, and refuses a malformed escape without a 500', async () => {
    const checklist = (site: string) => http.patch(`/api/operator/waf/sites/${site}/checklist`, { actingAs: operator, body: { exclusionsReviewed: true } })
    expect((await checklist('shop%2Eexample')).status).toBe(200)
    // %2525 is %25 once decoded: a site of that name, not one ending in %.
    const twice = await checklist('shop.example%2525')
    expect(twice.status).toBe(404)
    expect((await twice.json() as { message: string }).message).toContain('shop.example%25')
    expect((await checklist('%E0%A4%A')).status).toBe(404)
  })

  it('refuses a body host id that is not one, and one that names no host', async () => {
    const propose = (body: Record<string, unknown>) => http.post('/api/operator/cves/propose-patches', { actingAs: operator, body })
    for (const body of [{}, { hostId: 'x' }, { hostId: 1.5 }, { hostId: 0 }, { hostId: String(hostId) }])
      expect({ body, status: (await propose(body)).status }).toEqual({ body, status: 422 })
    expect((await propose({ hostId: hostId + 1000 })).status).toBe(404)
    expect((await propose({ hostId })).status).toBe(201)
  })

  it('refuses a body that is JSON but not an object, on host and operator routes, without a 500', async () => {
    const enrolled = enrolHost({ token: createEnrolmentToken('params-body'), name: 'params-body', platform: 'linux', role: 'server' })
    const asHost = { Authorization: `Bearer ${enrolled.credential}` }
    for (const raw of ['null', '[]', '"text"', '7']) {
      const headers = { 'Content-Type': 'application/json' }
      const responses = {
        enrol: await http.post('/api/hosts/enrol', { headers, body: raw }),
        findings: await http.post('/api/ingest/findings', { headers: { ...headers, ...asHost }, body: raw }),
        scans: await http.post('/api/ingest/scans', { headers: { ...headers, ...asHost }, body: raw }),
        checklist: await http.patch('/api/operator/waf/sites/shop.example/checklist', { actingAs: operator, headers, body: raw }),
      }
      for (const [route, res] of Object.entries(responses))
        expect({ raw, route, status: res.status }).toEqual({ raw, route, status: 422 })
      expect((await responses.checklist.json() as { message: string }).message).toBe('The request body must be a JSON object.')
    }
  })

  it('refuses a search limit that is not a whole number', async () => {
    for (const limit of ['abc', '0', '-3', '1.5'])
      expect({ limit, status: (await http.get(`/api/operator/search?q=shop&limit=${limit}`, { actingAs: operator })).status }).toEqual({ limit, status: 422 })
    expect((await http.get('/api/operator/search?q=shop&limit=5', { actingAs: operator })).status).toBe(200)
  })
})
