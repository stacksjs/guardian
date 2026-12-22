import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import process from 'node:process'
import { createEnrolmentToken, enrolHost, ingestFindings, authenticateHost } from '../../app/Guardian/ingest'
import { listEnrolmentTokens } from '../../app/Guardian/operator/enrolment'
import { listSignatureFeeds } from '../../app/Guardian/operator/feeds'
import { suppressFinding } from '../../app/Guardian/operator/hosts'
import { isFindingSuppressed, parsePolicy } from '../../packages/core/src/policy'
import { utcIso } from '../../packages/core/src/time'
import { freshDatabase } from '../support/database'

/** A UTC instant as the ORM stores it: no zone. */
function stored(ms: number): string {
  return new Date(ms).toISOString().slice(0, -1)
}

// Every value here names a UTC instant; reading one in the machine's own zone is the bug.
describe('timestamps on a server whose zone is not UTC', () => {
  const zone = process.env.TZ

  beforeAll(async () => {
    await freshDatabase()
  })

  afterAll(() => {
    if (zone === undefined)
      delete process.env.TZ
    else
      process.env.TZ = zone
  })

  it('expires an enrolment token at its stored instant, east and west of UTC', () => {
    process.env.TZ = 'Pacific/Kiritimati'
    // Ten hours left: read as UTC+14 local time, it would have expired four hours ago.
    const fresh = createEnrolmentToken('east', 10)
    expect(enrolHost({ token: fresh, name: 'utc-east', platform: 'linux', role: 'server' }).hostId).toBeGreaterThan(0)

    process.env.TZ = 'America/Los_Angeles'
    // An hour past: read as UTC-8 local time, it would still have seven hours to run.
    const late = createEnrolmentToken('west')
    EnrolmentToken.where('label', 'west').first()!.update({ expiresAt: stored(Date.now() - 3_600_000) })
    expect(listEnrolmentTokens().find(t => t.label === 'west')!.state).toBe('expired')
    expect(() => enrolHost({ token: late, name: 'utc-west', platform: 'linux', role: 'server' })).toThrow('Enrolment token has expired')
  })

  it('ages a signature feed from its stored instant', () => {
    process.env.TZ = 'America/Los_Angeles'
    const nowMs = Date.now()
    db.insertInto('signature_feeds').values({ name: 'utc-feed', source: 'guardian', version: '1', enabled: true, last_updated_at: stored(nowMs - 2 * 3_600_000) }).execute()
    expect(listSignatureFeeds(nowMs).feeds.find(f => f.name === 'utc-feed')!.ageHours).toBe(2)
  })

  it('stores a suppression expiry as the UTC instant written, and refuses one that is not ISO 8601', () => {
    process.env.TZ = 'America/Los_Angeles'
    const host = authenticateHost(enrolHost({ token: createEnrolmentToken('sup'), name: 'utc-sup', platform: 'linux', role: 'server' }).credential)!
    ingestFindings(host, [{ findingKey: 'utc.check:/x', check: 'utc.check', category: 'malware', severity: 'high', title: 'UTC check', seenAt: new Date().toISOString() }])
    const findingId = Number(Finding.where('finding_key', 'utc.check:/x').first()!.id)

    suppressFinding(findingId, { reason: 'known and accepted', expiresAt: '2099-12-31T10:00' }, 'ops@example.test')
    // A string on SQLite and a Date on Postgres; the same instant either way.
    expect(utcIso(db.selectFrom('findings').selectAll().where('id', '=', findingId).first()!.suppression_expires_at)).toBe('2099-12-31T10:00:00.000Z')
    for (const expiresAt of ['Dec 25 2099', '1', 'tomorrow'])
      expect(() => suppressFinding(findingId, { reason: 'known and accepted', expiresAt }, 'ops@example.test')).toThrow('ISO 8601')
  })

  it('gives every host a policy suppression that ends at the same instant', () => {
    process.env.TZ = 'America/Los_Angeles'
    const policy = parsePolicy({ name: 'utc', suppressions: [{ findingKey: 'k', reason: 'accepted', expiresAt: '2099-01-01T00:00' }] })
    expect(policy.suppressions[0]!.expiresAt).toBe('2099-01-01T00:00:00.000Z')
    const end = Date.UTC(2099, 0, 1)
    // A policy stored before expiries were normalized still ends at its UTC instant.
    const legacy = { ...policy, suppressions: [{ ...policy.suppressions[0]!, expiresAt: '2099-01-01T00:00' }] }
    expect(isFindingSuppressed('k', legacy, end - 1)).toBe(true)
    expect(isFindingSuppressed('k', legacy, end)).toBe(false)
    expect(() => parsePolicy({ name: 'utc', suppressions: [{ findingKey: 'k', reason: 'accepted', expiresAt: 'Dec 25 2099' }] })).toThrow('ISO 8601')
  })
})
