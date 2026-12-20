import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

/** How SQLite would run `sql`: the detail line of each step of its plan. */
async function plan(sql: string): Promise<string> {
  const rows = await db.unsafe(`EXPLAIN QUERY PLAN ${sql}`).execute() as Array<{ detail: string }>
  return rows.map(r => r.detail).join('\n')
}

describe.skipIf(onPostgres)('the hot lookups use an index', () => {
  beforeAll(async () => {
    await freshDatabase()
  }, 60_000)

  it('finds open commands across every host without reading them all', async () => {
    expect(await plan(`SELECT * FROM host_commands WHERE status IN ('pending', 'delivered')`)).toContain('host_commands_status_kind')
    expect(await plan(`SELECT * FROM host_commands WHERE kind = 'policy_sync' AND status = 'pending'`)).toContain('host_commands_status_kind')
  })

  it('reads detections and WAF events by time, fleet-wide, by index', async () => {
    expect(await plan(`SELECT * FROM detections WHERE created_at >= '2026-12-01'`)).toContain('detections_created')
    expect(await plan(`SELECT COUNT(*) FROM waf_events WHERE occurred_at >= '2026-12-01' AND occurred_at < '2026-12-02' AND action = 'blocked'`)).toContain('waf_events_occurred')
  })

  it('finds a detection\'s quarantine item, and the held items, by index', async () => {
    expect(await plan('SELECT * FROM quarantine_items WHERE detection_id = 7')).toContain('quarantine_items_detection')
    expect(await plan(`SELECT detection_id FROM quarantine_items WHERE state = 'held'`)).toContain('quarantine_items_state')
  })
})
