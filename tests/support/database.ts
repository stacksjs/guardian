import { flushRbacCache } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import { db, migrateAuthTables, runDatabaseMigration } from '@stacksjs/database'
import { resetThrottle } from '@stacksjs/defaults/app/Middleware/Throttle'
import { resetRateLimiters } from '@stacksjs/router'
import { refreshDatabase } from '@stacksjs/testing/database'

const state = globalThis as typeof globalThis & { __guardianSchemaReady?: Promise<void> }
const PRESERVED_SQLITE_TABLES = new Set(['migrations', 'oauth_clients'])

/**
 * Give the calling test file an empty database.
 *
 * Every call empties every table. Only the one-time schema setup is shared, through
 * `globalThis`, which all test files in one `bun test` process share. Memoizing the whole
 * reset, as this used to, meant only the first file in a run started empty; every later file
 * inherited the rows the earlier ones left.
 *
 * Why rows are cleared in SQL rather than with `refreshDatabase()`: its SQLite fast path copies
 * a `.snapshot` file over the live database file (`copyFileSync`) while WAL sidecars
 * (`-wal`/`-shm`) and open connections exist. Under `bun test --isolate` each file runs in a
 * fresh JS realm, so that copy runs repeatedly over an active WAL database, which causes
 * `SQLITE_CORRUPT` on Linux CI and `SQLITE_IOERR_VNODE` on macOS.
 *
 * - SQLite: run `refreshDatabase()` once, only when the schema is absent (an unmigrated
 *   checkout). Then each call deletes every row inside the existing connection, keeping
 *   `migrations` and the seeded `oauth_clients`, and resets AUTOINCREMENT counters.
 * - Postgres: migrate once, then each call runs `TRUNCATE ... RESTART IDENTITY CASCADE`
 *   (guarded by `test` in the database name).
 */
export async function freshDatabase(): Promise<void> {
  if (config.database?.default === 'postgres') {
    state.__guardianSchemaReady ??= migratePostgres()
    await state.__guardianSchemaReady
    await truncatePostgres()
  }
  else {
    state.__guardianSchemaReady ??= ensureSqliteSchema()
    await state.__guardianSchemaReady
    await clearSqlite()
  }
  // The rows behind the process-local role cache are gone, and ids restart, so a cached
  // answer for user 1 would describe the previous file's user 1.
  flushRbacCache()
  // So would the rate limiters' counts: a budget is keyed by user or host id, and the
  // previous file's user 1 may have spent this file's user 1's.
  resetRateLimiters()
  resetThrottle()
}

async function sqliteTables(): Promise<Set<string>> {
  const tables = (await db.unsafe(
    `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`,
  ).execute()) as Array<{ name: string }>
  return new Set(tables.map(t => t.name))
}

async function ensureSqliteSchema(): Promise<void> {
  const names = await sqliteTables()
  // Schema not migrated yet (or missing auth/RBAC/Guardian tables): bootstrap once.
  if (!names.has('hosts') || !names.has('host_commands') || !names.has('roles') || !names.has('users') || !names.has('oauth_clients'))
    await refreshDatabase()
}

async function clearSqlite(): Promise<void> {
  const names = await sqliteTables()

  // Clear all application and auth tables purely in SQL so SQLite WAL/handles stay 100% valid.
  await db.unsafe('PRAGMA foreign_keys = OFF').execute()
  try {
    for (const name of names) {
      if (PRESERVED_SQLITE_TABLES.has(name))
        continue
      await db.unsafe(`DELETE FROM "${name.replaceAll('"', '""')}"`).execute()
    }
    const sequence = (await db.unsafe(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'`).execute()) as Array<{ name: string }>
    if (sequence.length > 0) {
      const preserved = [...PRESERVED_SQLITE_TABLES].map(t => `'${t}'`).join(', ')
      await db.unsafe(`DELETE FROM sqlite_sequence WHERE name NOT IN (${preserved})`).execute()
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
async function migratePostgres(): Promise<void> {
  const name = String(config.database?.connections?.postgres?.name ?? '')
  if (!/(?:^|[_-])test(?:ing)?(?:$|[_-])/i.test(name))
    throw new Error(`Refusing to empty Postgres database "${name}": run the suite against one named like guardian_test`)

  const migrated = await runDatabaseMigration()
  if (migrated.isErr)
    throw migrated.error
}

async function truncatePostgres(): Promise<void> {
  const tables = (await db.unsafe(
    `SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename <> 'migrations'`,
  ).execute()) as Array<{ tablename: string }>
  if (tables.length > 0)
    await db.unsafe(`TRUNCATE TABLE ${tables.map(t => `"${t.tablename.replaceAll('"', '""')}"`).join(', ')} RESTART IDENTITY CASCADE`).execute()
}
