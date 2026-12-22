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
 * would say nothing; turned off, it names an index only when one can serve the query. Where two
 * could, an empty table prices both the same, so `rows` fills it first. All of it is rolled back.
 */
async function plan(sql: string, rows?: string): Promise<string> {
  if (!onPostgres) {
    const steps = await db.unsafe(`EXPLAIN QUERY PLAN ${sql}`).execute() as Array<{ detail: string }>
    return steps.map(step => step.detail).join('\n')
  }
  const pg = config.database!.connections!.postgres!
  const client = new SQL({ hostname: pg.host, port: Number(pg.port), username: pg.username, password: pg.password, database: pg.name, max: 1 })
  try {
    await client.unsafe('BEGIN')
    if (rows) {
      // The rows stand for a busy fleet's; the hosts they would belong to do not matter here.
      await client.unsafe('SET LOCAL session_replication_role = replica')
      await client.unsafe(rows)
      await client.unsafe('ANALYZE host_commands')
    }
    await client.unsafe('SET LOCAL enable_seqscan = off')
    const steps = await client.unsafe(`EXPLAIN ${sql}`) as Array<Record<string, string>>
    await client.unsafe('ROLLBACK')
    return steps.map(step => step['QUERY PLAN']).join('\n')
  }
  finally {
    await client.close()
  }
}

/** Two thousand open commands of every kind, so that status alone picks out far too many. */
const OPEN_COMMANDS = `INSERT INTO host_commands (uuid, host_id, kind, status)
  SELECT gen_random_uuid(), n % 50 + 1, (enum_range(NULL::host_commands_kind_type))[n % 5 + 1], 'pending'
  FROM generate_series(1, 2000) AS n`

describe('the hot lookups use an index', () => {
  beforeAll(async () => {
    await freshDatabase()
  }, 60_000)

  it('finds open commands across every host without reading them all', async () => {
    expect(await plan(`SELECT * FROM host_commands WHERE status IN ('pending', 'delivered')`)).toMatch(/host_commands_status_(kind|completed)/)
    expect(await plan(`SELECT * FROM host_commands WHERE kind = 'policy_sync' AND status = 'pending'`, OPEN_COMMANDS)).toContain('host_commands_status_kind')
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
