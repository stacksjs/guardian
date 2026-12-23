import { beforeEach, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { AUDIT_CHAINS_TABLE, auditChainGenesis, auditChainHash, canonicalAuditRow } from '@stacksjs/database'
import { AUDIT_LOG_CHAIN, AUDIT_LOG_CHAIN_SPEC, recordAudit, verifyAuditLogChain } from '../../app/Guardian/audit'
import { openAuditArchive, writeAuditLogsArchive } from '../../app/Guardian/retention'
import { freshDatabase, tamperWithAuditLog } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

function entries(): Array<Record<string, unknown>> {
  return db.selectFrom('audit_logs').selectAll().orderBy('chain_seq', 'asc').get() as Array<Record<string, unknown>>
}

function record(n: number, metadata?: Record<string, unknown>): void {
  recordAudit({ actor: 'chain@example.test', action: `chain.step${n}`, targetType: 'audit', targetId: n, reason: `step ${n}`, metadata })
}

describe('the audit log hash chain', () => {
  beforeEach(async () => {
    await freshDatabase()
  })

  it('writes each entry with its place and a hash over all it holds and the entry before', () => {
    record(1, { host: 'edge-1' })
    record(2)
    record(3, { nested: { a: 1 } })

    const rows = entries()
    expect(rows.map(r => Number(r.chain_seq))).toEqual([1, 2, 3])
    // Recomputed here with the framework's format, from the stored values.
    let hash = auditChainGenesis(AUDIT_LOG_CHAIN)
    for (const row of rows) {
      hash = auditChainHash(hash, AUDIT_LOG_CHAIN, Number(row.chain_seq), canonicalAuditRow(AUDIT_LOG_CHAIN_SPEC, row))
      expect(row.chain_hash).toBe(hash)
    }
    const head = db.selectFrom(AUDIT_CHAINS_TABLE).selectAll().where('name', '=', AUDIT_LOG_CHAIN).first() as Record<string, unknown>
    expect([Number(head.seq), head.hash]).toEqual([3, hash])

    expect(verifyAuditLogChain()).toMatchObject({ status: 'ok', checked: 3, head: { seq: 3, hash }, break: null, outside: 0 })
  })

  it('finds an entry edited after it was written, in any value, metadata included', () => {
    record(1)
    record(2, { reason: 'original' })
    record(3)
    const second = entries()[1]!
    for (const [column, value] of [['metadata', JSON.stringify({ reason: 'rewritten' })], ['actor', 'someone-else@example.test'], ['reason', null], ['created_at', '2020-01-01T00:00:00.000']] as const) {
      const before = second[column]
      tamperWithAuditLog(() => { db.updateTable('audit_logs').set({ [column]: value }).where('id', '=', Number(second.id)).execute() })
      const report = verifyAuditLogChain()
      expect({ column, status: report.status, seq: report.break?.seq, reason: report.break?.reason }).toEqual({ column, status: 'broken', seq: 2, reason: 'edited' })
      expect(report.checked).toBe(1)
      tamperWithAuditLog(() => { db.updateTable('audit_logs').set({ [column]: before }).where('id', '=', Number(second.id)).execute() })
    }
    expect(verifyAuditLogChain().status).toBe('ok')
  })

  it('is refused a change or a deletion by the database itself', () => {
    record(1)
    record(2)
    const [first] = entries()
    const id = Number(first!.id)
    expect(() => db.updateTable('audit_logs').set({ reason: 'rewritten' }).where('id', '=', id).execute()).toThrow('audit_logs is append-only')
    expect(() => db.updateTable('audit_logs').set({ chain_seq: null, chain_hash: null }).where('id', '=', id).execute()).toThrow('audit_logs is append-only')
    expect(() => db.deleteFrom('audit_logs').where('id', '=', id).execute()).toThrow('audit_logs is append-only')

    // An upsert takes an entry's place without an UPDATE or a DELETE of its own on SQLite.
    db.insertInto('audit_logs').values({ uuid: crypto.randomUUID(), actor: 'x', action: 'legacy', target_type: 'audit', target_id: '9' }).execute()
    if (!onPostgres) {
      for (const sql of [
        `INSERT OR REPLACE INTO audit_logs (id, uuid, actor, action, target_type, target_id) VALUES (${id}, 'forged', 'x', 'forged', 'audit', '1')`,
        `INSERT OR REPLACE INTO audit_logs (uuid, actor, action, target_type, target_id) VALUES ('${first!.uuid}', 'x', 'forged', 'audit', '1')`,
        `INSERT OR REPLACE INTO audit_logs (uuid, chain_seq, actor, action, target_type, target_id) VALUES ('forged', 1, 'x', 'forged', 'audit', '1')`,
        `UPDATE OR REPLACE audit_logs SET chain_seq = 1 WHERE action = 'legacy'`,
        `UPDATE OR REPLACE audit_logs SET uuid = '${first!.uuid}' WHERE action = 'legacy'`,
        `UPDATE OR REPLACE audit_logs SET id = ${id} WHERE action = 'legacy'`,
      ])
        expect(() => db.unsafe(sql).execute(), sql).toThrow('audit_logs is append-only')
    }
    tamperWithAuditLog(() => { db.deleteFrom('audit_logs').where('action', '=', 'legacy').execute() })

    expect(entries()[0]).toEqual(first!)
    expect(entries()).toHaveLength(2)
    record(3)
    expect(verifyAuditLogChain()).toMatchObject({ status: 'ok', checked: 3 })
  })

  it('finds an entry removed from the middle or the end, and one added outside the chain', () => {
    for (let n = 1; n <= 4; n++) record(n)
    const rows = entries()

    tamperWithAuditLog(() => { db.deleteFrom('audit_logs').where('id', '=', Number(rows[1]!.id)).execute() })
    expect(verifyAuditLogChain()).toMatchObject({ status: 'broken', break: { seq: 2, reason: 'missing' } })
    db.insertInto('audit_logs').values(rows[1]!).execute()
    expect(verifyAuditLogChain().status).toBe('ok')

    tamperWithAuditLog(() => { db.deleteFrom('audit_logs').where('id', '=', Number(rows[3]!.id)).execute() })
    expect(verifyAuditLogChain()).toMatchObject({ status: 'broken', break: { seq: 4, reason: 'missing' } })
    db.insertInto('audit_logs').values(rows[3]!).execute()

    db.insertInto('audit_logs').values({ uuid: crypto.randomUUID(), actor: 'x', action: 'forged', target_type: 'audit', target_id: '9' }).execute()
    expect(verifyAuditLogChain()).toMatchObject({ status: 'broken', break: null, outside: 1 })
  })

  it('finds a chain rewritten from an entry on, against a head recorded before', () => {
    record(1)
    record(2)
    const anchored = verifyAuditLogChain().head!
    // Someone with the database rewrites entry 2 and every hash after it, head included.
    const rows = entries()
    const forged = { ...rows[1]!, reason: 'rewritten' }
    const hash = auditChainHash(String(rows[0]!.chain_hash), AUDIT_LOG_CHAIN, 2, canonicalAuditRow(AUDIT_LOG_CHAIN_SPEC, forged))
    tamperWithAuditLog(() => { db.updateTable('audit_logs').set({ reason: 'rewritten', chain_hash: hash }).where('id', '=', Number(rows[1]!.id)).execute() })
    db.updateTable(AUDIT_CHAINS_TABLE).set({ hash }).where('name', '=', AUDIT_LOG_CHAIN).execute()
    record(3)

    // The chain verifies on its own, but no longer passes through the recorded head.
    const now = verifyAuditLogChain()
    expect(now.status).toBe('ok')
    expect(entries().find(r => Number(r.chain_seq) === anchored.seq)!.chain_hash).not.toBe(anchored.hash)
  })

  it('adds entries written before the chain started, oldest first, on the next entry', () => {
    for (let n = 1; n <= 3; n++)
      db.insertInto('audit_logs').values({ uuid: crypto.randomUUID(), actor: 'legacy@example.test', action: `legacy.${n}`, target_type: 'audit', target_id: String(n), metadata: JSON.stringify({ n }) }).execute()
    expect(verifyAuditLogChain()).toMatchObject({ status: 'unchained', outside: 3 })

    record(4)
    const rows = entries()
    expect(rows.map(r => [r.action, Number(r.chain_seq)])).toEqual([['legacy.1', 1], ['legacy.2', 2], ['legacy.3', 3], ['chain.step4', 4]])
    expect(verifyAuditLogChain()).toMatchObject({ status: 'ok', checked: 4, outside: 0 })
  })

  it('moves the entry and the head together: a transaction that fails takes both back', () => {
    record(1)
    const before = verifyAuditLogChain().head
    expect(() => db.transaction(() => {
      record(2)
      throw new Error('the operator action failed after auditing')
    })).toThrow('the operator action failed after auditing')
    expect(verifyAuditLogChain()).toMatchObject({ status: 'ok', checked: 1, head: before })
    record(2)
    expect(verifyAuditLogChain()).toMatchObject({ status: 'ok', checked: 2 })
  })

  it('puts each entry\'s place and hash in the archive', async () => {
    record(1)
    record(2)
    const archive = writeAuditLogsArchive()
    const lines = (await new Response(openAuditArchive(archive)).text()).trimEnd().split('\n').map(line => JSON.parse(line) as Record<string, unknown>)
    expect(lines.map(l => [l.chainSeq, l.chainHash])).toEqual(entries().map(r => [Number(r.chain_seq), r.chain_hash]))
    expect(lines.every(l => typeof l.uuid === 'string')).toBe(true)
  })
})
