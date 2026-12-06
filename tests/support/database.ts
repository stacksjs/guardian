import { config } from '@stacksjs/config'
import { db, migrateAuthTables, runDatabaseMigration } from '@stacksjs/database'
import { refreshDatabase } from '@stacksjs/testing/database'

const state = globalThis as typeof globalThis & { __guardianDatabaseRefreshed?: Promise<void> }
const PRESERVED_SQLITE_TABLES = new Set(['migrations', 'oauth_clients'])

/**
 * Reset the test database safely across `bun test --isolate` realms.
 *
 * `@stacksjs/testing`'s SQLite `refreshDatabase()` fast path copies a `.snapshot` file over the
 * live database file (`copyFileSync`) while WAL sidecars (`-wal`/`-shm`) and open connections
 * exist. Under `bun test --isolate`, each file runs in a fresh JS realm so `copyFileSync` runs
 * repeatedly over an active WAL database, causing `SQLITE_CORRUPT` on Linux CI and
 * `SQLITE_IOERR_VNODE` on macOS.
 *
 * Instead:
 * - On SQLite, run `refreshDatabase()` only when the schema is absent (e.g. an unmigrated fresh
 *   checkout). Once the schema is present, clear rows via pure SQL (`DELETE FROM`) inside the
 *   existing connection while preserving `migrations` and seeded `oauth_clients`.
 * - On Postgres, migrate and `TRUNCATE ... RESTART IDENTITY CASCADE` (guarded by `test` in DB name).
 */
export function freshDatabase(): Promise<void> {
  state.__guardianDatabaseRefreshed ??= config.database?.default === 'postgres'
    ? refreshPostgres()
    : refreshSqlite()
  return state.__guardianDatabaseRefreshed
}

async function refreshSqlite(): Promise<void> {
  const tables = (await db.unsafe(
    `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`,
  ).execute()) as Array<{ name: string }>
  const names = new Set(tables.map(t => t.name))

  // Schema not migrated yet (or missing auth/RBAC/Guardian tables): bootstrap once.
  if (!names.has('hosts') || !names.has('host_commands') || !names.has('roles') || !names.has('users') || !names.has('oauth_clients')) {
    await refreshDatabase()
    return
  }

  // Clear all application and auth tables purely in SQL so SQLite WAL/handles stay 100% valid.
  await db.unsafe('PRAGMA foreign_keys = OFF').execute()
  try {
    for (const name of names) {
      if (PRESERVED_SQLITE_TABLES.has(name))
        continue
      await db.unsafe(`DELETE FROM "${name.replaceAll('"', '""')}"`).execute()
    }
  }
  finally {
    await db.unsafe('PRAGMA foreign_keys = ON').execute()
  }

  // Ensure the personal access client row exists for `http.*({ actingAs })` helpers.
  const clients = (await db.unsafe('SELECT id FROM oauth_clients WHERE personal_access_client = 1 AND revoked = 0 LIMIT 1').execute()) as Array<{ id: number }>
  if (clients.length === 0)
    await migrateAuthTables()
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
