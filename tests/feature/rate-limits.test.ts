import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { http } from '@stacksjs/testing'
import { createEnrolmentToken, enrolHost } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

/** Requests until the first 429, or -1 if none came within `max`. */
async function requestsUntilLimited(send: () => Promise<Response>, max: number): Promise<number> {
  for (let i = 0; i < max; i++) {
    const res = await send()
    if (res.status === 429)
      return i
    expect(res.status).toBeLessThan(400)
  }
  return -1
}

describe.skipIf(onPostgres)('rate limits that count the caller, not the address it shares', () => {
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
})
