import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { SQL } from 'bun'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

/**
 * How the database would run `sql`, as the text of its plan.
 *
 * SQLite: the detail line of each step. Postgres: the plan with sequential scans turned off for
 * the one transaction, because its planner rightly reads a table of a few test rows whole, which
 * would say nothing; turned off, it names an index only when one can serve the query.
 */
async function plan(sql: string): Promise<string> {
  if (!onPostgres) {
    const rows = await db.unsafe(`EXPLAIN QUERY PLAN ${sql}`).execute() as Array<{ detail: string }>
    return rows.map(r => r.detail).join('\n')
  }
  const pg = config.database!.connections!.postgres!
  const client = new SQL({ hostname: pg.host, port: Number(pg.port), username: pg.username, password: pg.password, database: pg.name })
  try {
    const rows = await client.begin(async (tx) => {
      await tx`SET LOCAL enable_seqscan = off`
      return await tx.unsafe(`EXPLAIN ${sql}`)
    }) as Array<Record<string, string>>
    return rows.map(r => r['QUERY PLAN']).join('\n')
  }
  finally {
    await client.close()
  }
}

describe('the hot lookups use an index', () => {
  beforeAll(async () => {
    await freshDatabase()
  }, 60_000)

  it('finds open commands across every host without reading them all', async () => {
    expect(await plan(`SELECT * FROM host_commands WHERE status IN ('pending', 'delivered')`)).toMatch(/host_commands_status_(kind|completed)/)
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

  it('finds a host\'s held files, finished commands, audit entries by time and a host\'s tokens by index', async () => {
    expect(await plan(`SELECT * FROM quarantine_items WHERE host_id = 7 AND state = 'held'`)).toContain('quarantine_items_host_state')
    expect(await plan(`SELECT id FROM host_commands WHERE status = 'completed' AND completed_at < '2026-12-01'`)).toContain('host_commands_status_completed')
    expect(await plan(`SELECT * FROM audit_logs WHERE created_at >= '2026-12-01'`)).toContain('audit_logs_created')
    expect(await plan('SELECT id FROM enrolment_tokens WHERE host_id = 7')).toContain('enrolment_tokens_host')
  })
})
