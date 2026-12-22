import { Database } from 'bun:sqlite'
import { describe, expect, it } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const DIR = join(import.meta.dir, '../../database/migrations')
/** Guardian's own migrations; the starter's before them need tables the framework makes at run time. */
const FIRST = '1789486698582-create-cve_exposures-table.sql'
const LAST = '1789486698619-create-audit_logs_chain_seq_unique-index-in-audit_logs.sql'
const files = readdirSync(DIR).filter(f => f.endsWith('.sql') && f >= FIRST && f <= LAST).sort()

/** Apply the files between two names, `from` excluded and `to` included, as `buddy migrate` orders them. */
function apply(db: Database, from: string | null, to: string): void {
  for (const file of files) {
    if ((from === null || file > from) && file <= to)
      db.run(readFileSync(join(DIR, file), 'utf8'))
  }
}

/**
 * Three columns were added as nullable and made required by a later table rebuild. SQLite copies
 * the rows across, so one row without a value used to fail the rebuild and stop every migration
 * after it. Each case stops where that column was still nullable, stores such rows, and goes on.
 */
const CASES = [
  {
    column: 'inventory_run',
    table: 'cve_exposures',
    added: '1789486698603-alter-signature_feeds-columns.sql',
    rebuilt: '1789486698604-auto-misc.sql',
    insert: `INSERT INTO cve_exposures (id, package, ecosystem, installed_version, cve_id, severity, host_id, inventory_run) VALUES (?, 'openssl', 'dpkg', '3.0.' || ?1, 'CVE-2026-000' || ?1, 'high', 1, ?)`,
  },
  {
    column: 'finding_key',
    table: 'findings',
    added: '1789486698606-alter-guardian-operator-columns.sql',
    rebuilt: '1789486698607-auto-misc.sql',
    insert: `INSERT INTO findings (id, "check", category, severity, title, first_seen_at, last_seen_at, host_id, finding_key) VALUES (?, 'ssh.root', 'hardening', 'high', 'Root login', '2026-11-18', '2026-11-18', 1, ?)`,
  },
  {
    column: 'event_id',
    table: 'waf_events',
    added: '1789486698607-auto-misc.sql',
    rebuilt: '1789486698608-auto-misc.sql',
    insert: `INSERT INTO waf_events (id, occurred_at, site, action, client_ip, method, path, host_id, event_id) VALUES (?, '2026-11-18', 'shop.example', 'logged', '198.51.100.7', 'GET', '/', 1, ?)`,
  },
]

describe('migrations over rows from before a column was required', () => {
  for (const { column, table, added, rebuilt, insert } of CASES) {
    it(`fills ${table}.${column} before the rebuild that requires it`, () => {
      const db = new Database(':memory:')
      try {
        apply(db, null, added)
        db.run('PRAGMA foreign_keys = OFF')
        db.query(insert).run(1, null)
        db.query(insert).run(2, null)
        db.query(insert).run(3, 'kept')
        apply(db, added, rebuilt)
        const rows = db.query(`SELECT id, "${column}" AS value FROM "${table}" ORDER BY id`).all() as Array<{ id: number, value: string }>
        expect(rows.map(r => r.id)).toEqual([1, 2, 3])
        expect(rows[0]!.value).toStartWith('before-')
        expect(rows[1]!.value).toStartWith('before-')
        expect(rows[2]!.value).toBe('kept')
        apply(db, rebuilt, LAST)
      }
      finally {
        db.close()
      }
    })
  }
})
