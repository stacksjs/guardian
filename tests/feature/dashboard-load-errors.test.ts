import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { db } from '@stacksjs/database'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('a dashboard page whose data cannot be loaded', () => {
  beforeAll(async () => {
    await freshDatabase()
  }, 60_000)

  it('renders the navigation and an alert instead of failing, and shows no content or cause', async () => {
    // Every table gone, inside a transaction that is rolled back afterwards: each page's queries
    // fail as they would against a database that is not there, and the next test file still
    // finds its schema.
    const tables = await db.unsafe('SELECT name FROM sqlite_master WHERE type = \'table\' AND name NOT LIKE \'sqlite_%\'').execute() as Array<{ name: string }>
    db.unsafe('BEGIN').execute()
    try {
      for (const { name } of tables)
        db.unsafe(`DROP TABLE "${name}"`).execute()
      for (const page of ['index', 'hosts', 'detections', 'incidents', 'vulnerabilities', 'waf', 'policies', 'quarantine', 'feeds', 'settings']) {
        const html = await renderView(`dashboard/${page}`)
        const alert = html.match(/<div role="alert"[^>]*>([^<]*)<\/div>/)?.[1] ?? ''
        expect({ page, alert }).toEqual({ page, alert: expect.stringMatching(/^The .+ could not be loaded, so none are shown\. Reload the page to try again; the server log says what went wrong\.$/) })
        expect({ page, nav: html.includes('aria-label="Guardian navigation"') }).toEqual({ page, nav: true })
        // The database's own words stay in the log.
        expect({ page, leaked: /no such table|SQLITE/i.test(html) }).toEqual({ page, leaked: false })
      }
    }
    finally {
      db.unsafe('ROLLBACK').execute()
    }
    const remaining = await db.unsafe('SELECT COUNT(*) AS n FROM sqlite_master WHERE type = \'table\' AND name = \'hosts\'').execute() as Array<{ n: number }>
    expect(remaining[0]!.n).toBe(1)
  }, 300_000)
})
