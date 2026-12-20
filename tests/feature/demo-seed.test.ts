import { describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { seedGuardianDemoFleet } from '../../app/Guardian/seed'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('the demo fleet seed', () => {
  it('seeds a fresh database once, and leaves a seeded one alone', async () => {
    await freshDatabase()
    const first = seedGuardianDemoFleet()
    expect(first.skipped).toBe(false)
    expect(first.hostsSeeded).toBeGreaterThan(0)
    expect(Number(db.selectFrom('hosts').count())).toBe(first.hostsSeeded)
    // The seeded site's graduation runs from its first seeded event and carries its exclusion.
    const graduation = db.selectFrom('waf_graduations').selectAll().where('site', '=', 'shop.example').first() as { exclusions: string, detection_started_at: string }
    expect(JSON.parse(graduation.exclusions)).toHaveLength(1)
    expect(graduation.detection_started_at).toBeTruthy()

    expect(seedGuardianDemoFleet()).toEqual({ hostsSeeded: 0, skipped: true })
  }, 60_000)
})
