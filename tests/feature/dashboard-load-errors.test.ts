import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { db } from '@stacksjs/database'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

/**
 * Take every table away for the length of `render`, then put them back.
 *
 * SQLite: drop them inside a transaction that is rolled back, on the one connection the pages
 * also use. Postgres serves the pages from a pool, where a drop in an open transaction would
 * hold every other connection waiting on its lock instead of failing it, so the schema itself is
 * moved aside and an empty one stands in, then the real one is moved back.
 */
async function withoutTables(render: () => Promise<void>): Promise<void> {
  if (onPostgres) {
    await db.unsafe('ALTER SCHEMA public RENAME TO guardian_hidden').execute()
    try {
      await db.unsafe('CREATE SCHEMA public').execute()
      await render()
    }
    finally {
      await db.unsafe('DROP SCHEMA IF EXISTS public CASCADE').execute()
      await db.unsafe('ALTER SCHEMA guardian_hidden RENAME TO public').execute()
    }
    return
  }
  const tables = await db.unsafe('SELECT name FROM sqlite_master WHERE type = \'table\' AND name NOT LIKE \'sqlite_%\'').execute() as Array<{ name: string }>
  db.unsafe('BEGIN').execute()
  try {
    for (const { name } of tables)
      db.unsafe(`DROP TABLE "${name}"`).execute()
    await render()
  }
  finally {
    db.unsafe('ROLLBACK').execute()
  }
}

describe('a dashboard page whose data cannot be loaded', () => {
  beforeAll(async () => {
    await freshDatabase()
  }, 60_000)

  it('renders the navigation and an alert instead of failing, and shows no content or cause', async () => {
    // Every table gone, then back: each page's queries fail as they would against a database
    // that is not there, and the next test file still finds its schema.
    await withoutTables(async () => {
      for (const page of ['index', 'hosts', 'detections', 'incidents', 'vulnerabilities', 'waf', 'policies', 'quarantine', 'feeds', 'settings']) {
          const html = await renderView(`dashboard/${page}`)
          const alert = html.match(/<div role="alert"[^>]*>([^<]*)<\/div>/)?.[1] ?? ''
          expect({ page, alert }).toEqual({ page, alert: expect.stringMatching(/^The .+ could not be loaded, so none are shown\. Reload the page to try again; the server log says what went wrong\.$/) })
          expect({ page, nav: html.includes('aria-label="Guardian navigation"') }).toEqual({ page, nav: true })
          // The database's own words stay in the log.
          expect({ page, leaked: /no such table|does not exist|SQLITE|PostgresError/i.test(html) }).toEqual({ page, leaked: false })
        }
    })
    const remaining = onPostgres
      ? await db.unsafe('SELECT COUNT(*) AS n FROM pg_tables WHERE schemaname = current_schema() AND tablename = \'hosts\'').execute() as Array<{ n: number | string }>
      : await db.unsafe('SELECT COUNT(*) AS n FROM sqlite_master WHERE type = \'table\' AND name = \'hosts\'').execute() as Array<{ n: number | string }>
    expect(Number(remaining[0]!.n)).toBe(1)
  }, 300_000)
})
