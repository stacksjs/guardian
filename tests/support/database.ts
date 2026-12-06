import * as fs from 'node:fs'
import { config } from '@stacksjs/config'
import { db, fetchSqliteFile, runDatabaseMigration } from '@stacksjs/database'
import { refreshDatabase } from '@stacksjs/testing/database'

const state = globalThis as typeof globalThis & { __guardianDatabaseRefreshed?: Promise<void> }
const REFRESH_PID_ENV = '__GUARDIAN_TEST_DB_REFRESHED_PID'

/**
 * `refreshDatabase()` at most once per test process.
 *
 * Its SQLite fast path copies the migrated snapshot over the live database file while the
 * connection is open (and without clearing `-wal`/`-shm` sidecars), which corrupts SQLite on
 * Linux (`SQLITE_CORRUPT`) and fails with `SQLITE_IOERR_VNODE` on macOS if triggered a second
 * time in the same `bun test` process. Bun may isolate `globalThis` per test file, so we guard
 * with `process.env[REFRESH_PID_ENV]` across files as well as an in-realm promise.
 */
export function freshDatabase(): Promise<void> {
  if (process.env[REFRESH_PID_ENV] === String(process.pid))
    return Promise.resolve()

  state.__guardianDatabaseRefreshed ??= (async () => {
    if (config.database?.default === 'postgres') {
      await refreshPostgres()
    }
    else {
      const sqlitePath = fetchSqliteFile()
      for (const suffix of ['-wal', '-shm']) {
        const sidecar = `${sqlitePath}${suffix}`
        if (fs.existsSync(sidecar))
          fs.unlinkSync(sidecar)
      }
      await refreshDatabase()
    }
    process.env[REFRESH_PID_ENV] = String(process.pid)
  })()
  return state.__guardianDatabaseRefreshed
}

/**
 * Migrate and empty a Postgres test database.
 *
 * `refreshDatabase()` resets SQLite and MySQL only: on Postgres it returns without migrating or
 * truncating, so a fresh database had no tables and a reused one kept the last run's rows. This
 * applies `database/migrations/postgres` and then truncates every table but the migrations
 * ledger. It refuses a database without `test` or `testing` as a word of its name (`guardian_test`,
 * not `guardian_latest`), because it empties whatever the connection names.
 *
 * Remove this once `refreshDatabase()` resets Postgres itself (stacksjs/stacks#3355).
 */
async function refreshPostgres(): Promise<void> {
  const name = String(config.database?.connections?.postgres?.name ?? '')
  if (!/(?:^|[_-])test(?:ing)?(?:$|[_-])/i.test(name))
    throw new Error(`Refusing to empty Postgres database "${name}": run the suite against one named like guardian_test`)

  const migrated = await runDatabaseMigration()
  if (migrated.isErr)
    throw migrated.error

  const tables = (await db.unsafe(
    `SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename <> 'migrations'`,
  ).execute()) as Array<{ tablename: string }>
  if (tables.length > 0)
    await db.unsafe(`TRUNCATE TABLE ${tables.map(t => `"${t.tablename.replaceAll('"', '""')}"`).join(', ')} RESTART IDENTITY CASCADE`).execute()
}
