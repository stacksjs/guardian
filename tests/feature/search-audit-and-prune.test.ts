import { beforeAll, describe, expect, it } from 'bun:test'
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { EICAR_TEST_STRING, QuarantineStore } from '../../packages/core/src'
import { runQuarantineCommand } from '../../packages/cli/src/commands'
import { recordAudit } from '../../app/Guardian/audit'
import { createEnrolmentToken, enrolHost, ingestCveExposure, ingestFindings, ingestScans, ingestWafEvents } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe('QuarantineStore.prune() and CLI quarantine prune', () => {
  it('prunes expired restored/deleted records and orphan blobs while protecting held items unless --include-held --yes', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-qprune-'))
    const dataDir = path.join(tmpDir, 'data')
    const workDir = path.join(tmpDir, 'work')
    fs.mkdirSync(workDir, { recursive: true })

    try {
      const store = new QuarantineStore(path.join(dataDir, 'quarantine'))
      const fileHeld = path.join(workDir, 'held.com')
      const fileDel = path.join(workDir, 'del.com')
      fs.writeFileSync(fileHeld, EICAR_TEST_STRING)
      fs.writeFileSync(fileDel, EICAR_TEST_STRING)

      const recHeld = store.quarantineFile(fileHeld, { signature: 'Eicar-Test-Signature', source: 'clamav', severity: 'high' })
      const recDel = store.quarantineFile(fileDel, { signature: 'Eicar-Test-Signature', source: 'clamav', severity: 'high' })
      store.remove(recDel.id, { reason: 'Confirmed test' })

      // Drop an orphaned .quar blob directly into blobs/
      const orphanPath = path.join(dataDir, 'quarantine', 'blobs', 'orphan-blob.quar')
      fs.writeFileSync(orphanPath, 'stray-data', { mode: 0o600 })

      // Default prune (days=0) deletes the expired deleted record, keeps the held record, and only
      // reports the orphan blob, which could be the only copy of a file.
      const resDefault = await runQuarantineCommand('prune', undefined, { days: 0 }, { dataDir })
      expect(resDefault.exitCode).toBe(0)
      const dataDefault = resDefault.data as { prunedRecords: number, prunedHeldBlobs: number, orphanBlobs: number, prunedOrphanBlobs: number, remainingRecords: number }
      expect(dataDefault.prunedRecords).toBe(1)
      expect(dataDefault.prunedHeldBlobs).toBe(0)
      expect(dataDefault.orphanBlobs).toBe(1)
      expect(dataDefault.prunedOrphanBlobs).toBe(0)
      expect(dataDefault.remainingRecords).toBe(1)
      expect(resDefault.humanText).toContain('--include-orphans --yes')
      expect(fs.existsSync(orphanPath)).toBe(true)
      expect(fs.existsSync(recHeld.storedPath)).toBe(true)

      // Deleting orphans needs --yes, then removes only the orphan.
      expect((await runQuarantineCommand('prune', undefined, { days: 0, includeOrphans: true }, { dataDir })).exitCode).toBe(4)
      const orphansGone = await runQuarantineCommand('prune', undefined, { days: 0, includeOrphans: true, yes: true }, { dataDir })
      expect((orphansGone.data as { prunedOrphanBlobs: number }).prunedOrphanBlobs).toBe(1)
      expect(fs.existsSync(orphanPath)).toBe(false)
      expect(fs.existsSync(recHeld.storedPath)).toBe(true)

      // Pruning held blobs without --yes is refused (exit code 4)
      const refused = await runQuarantineCommand('prune', undefined, { days: 0, includeHeld: true }, { dataDir })
      expect(refused.exitCode).toBe(4)

      // Pruning held blobs with --include-held --yes removes the expired held blob
      const confirmed = await runQuarantineCommand('prune', undefined, { days: 0, includeHeld: true, yes: true }, { dataDir })
      expect(confirmed.exitCode).toBe(0)
      expect((confirmed.data as { prunedHeldBlobs: number, remainingRecords: number }).prunedHeldBlobs).toBe(1)
      expect((confirmed.data as { remainingRecords: number }).remainingRecords).toBe(0)
      expect(fs.existsSync(recHeld.storedPath)).toBe(false)
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

describe.skipIf(onPostgres)('fleet global search and audit-log cryptographic integrity', () => {
  let viewer: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    viewer = await User.create({ name: 'Search Viewer', email: 'search-viewer@example.test', password: 'password-for-search' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('viewer', guard))
      await createRole('viewer', guard)
    await assignRole(viewer.id, 'viewer', guard)

    const token = createEnrolmentToken('search-host', 2)
    const enrolled = enrolHost({ token, name: 'search-tokyo-09', platform: 'linux', role: 'server' })
    const host = Host.find(enrolled.hostId)!
    const ts = new Date().toISOString()

    ingestScans(host, [{
      scanKey: 'search-scan-1',
      target: '/srv/uploads',
      trigger: 'upload',
      startedAt: ts,
      finishedAt: ts,
      files: 1,
      bytes: 68,
      detections: [{
        path: '/srv/uploads/payload.bin',
        signature: 'Trojan.SearchNeedle.Alpha',
        source: 'guardian',
        severity: 'critical',
        sha256: 'f123456789abcdef'.repeat(4),
        action: 'quarantined',
      }],
    }])
    ingestCveExposure(host, {
      inventoryRun: 'search-inv-1',
      exposures: [{
        cveId: 'CVE-2026-55119',
        ecosystem: 'dpkg',
        package: 'libsearch-ssl',
        installedVersion: '1.2.3',
        severity: 'high',
        kev: true,
      }],
    })
    ingestFindings(host, [{
      findingKey: 'kernel.search_check:/proc/sys',
      check: 'kernel.search_check',
      category: 'kernel',
      severity: 'high',
      title: 'Kernel sysctl search_needle_finding disabled',
    }])
    ingestWafEvents(host, [{
      eventId: 'search-waf-1',
      occurredAt: ts,
      site: 'portal.tokyo.example',
      ruleId: 942100,
      anomalyScore: 12,
      action: 'blocked',
      clientIp: '198.51.100.242',
      method: 'POST',
      path: '/api/login',
      messages: ['SQLi'],
    }])
    recordAudit({ actor: 'search-audit-actor@example.test', action: 'search.test.event', targetType: 'host', targetId: enrolled.hostId })
  })

  it('searches across hosts, detections, CVEs, findings, WAF events, and audit logs', async () => {
    expect((await http.get('/api/operator/search?q=tokyo')).status).toBe(401)
    expect((await http.get('/api/operator/search?q=a', { actingAs: viewer })).status).toBe(422)

    const hostSearch = await (await http.get('/api/operator/search?q=search-tokyo-09', { actingAs: viewer })).json() as { hosts: Array<{ name: string }> }
    expect(hostSearch.hosts.some(h => h.name === 'search-tokyo-09')).toBe(true)

    const shaSearch = await (await http.get('/api/operator/search?q=f123456789abcdef', { actingAs: viewer })).json() as { detections: Array<{ signature: string }> }
    expect(shaSearch.detections.some(d => d.signature === 'Trojan.SearchNeedle.Alpha')).toBe(true)

    const cveSearch = await (await http.get('/api/operator/search?q=CVE-2026-55119', { actingAs: viewer })).json() as { cves: Array<{ cveId: string }> }
    expect(cveSearch.cves.some(c => c.cveId === 'CVE-2026-55119')).toBe(true)

    const ipSearch = await (await http.get('/api/operator/search?q=198.51.100.242', { actingAs: viewer })).json() as { wafEvents: Array<{ site: string }> }
    expect(ipSearch.wafEvents.some(w => w.site === 'portal.tokyo.example')).toBe(true)

    const findingSearch = await (await http.get('/api/operator/search?q=search_needle_finding', { actingAs: viewer })).json() as { findings: Array<{ check: string }> }
    expect(findingSearch.findings.some(f => f.check === 'kernel.search_check')).toBe(true)
  })

  it('exposes monotonic SHA-256 audit chain integrity and signed archive headers', async () => {
    const res1 = await http.get('/api/operator/audit-logs/integrity', { actingAs: viewer })
    expect(res1.status).toBe(200)
    const int1 = await res1.json() as { totalRecords: number, monotonicIds: boolean, chainDigestSha256: string }
    expect(int1.totalRecords).toBeGreaterThanOrEqual(1)
    expect(int1.monotonicIds).toBe(true)
    expect(int1.chainDigestSha256).toMatch(/^[0-9a-f]{64}$/)

    // Adding a new audit entry advances the cryptographic hash chain deterministically
    recordAudit({ actor: 'chain-test@example.test', action: 'chain.advance', targetType: 'audit', targetId: '1' })
    const int2 = await (await http.get('/api/operator/audit-logs/integrity', { actingAs: viewer })).json() as { totalRecords: number, chainDigestSha256: string }
    expect(int2.totalRecords).toBe(int1.totalRecords + 1)
    expect(int2.chainDigestSha256).not.toBe(int1.chainDigestSha256)

    // NDJSON archive carries defensive security headers and exact SHA-256 digest header
    const archRes = await http.get('/api/operator/audit-logs/archive', { actingAs: viewer })
    expect(archRes.status).toBe(200)
    expect(archRes.headers.get('x-content-type-options')).toBe('nosniff')
    expect(archRes.headers.get('x-frame-options')).toBe('DENY')
    const body = await archRes.text()
    const expectedSha = crypto.createHash('sha256').update(body, 'utf8').digest('hex')
    expect(archRes.headers.get('x-guardian-archive-sha256')).toBe(expectedSha)
  })

  it('reads the audit log a page at a time to the same chain and archive', async () => {
    // Enough entries to cross several pages.
    const t0 = Date.parse('2026-03-01T00:00:00Z')
    db.transaction(() => {
      for (let i = 0; i < 2100; i++) {
        db.insertInto('audit_logs').values({
          actor: 'paging@example.test',
          action: i % 2 ? 'paging.odd' : 'paging.even',
          target_type: 'audit',
          target_id: String(i),
          uuid: crypto.randomUUID(),
          created_at: new Date(t0 + i * 60_000).toISOString(),
        }).execute()
      }
    })

    // The chain, recomputed here from one read of the whole log.
    const all = db.selectFrom('audit_logs').selectAll().orderBy('id', 'asc').get() as Array<Record<string, unknown>>
    let chain = '0'.repeat(64)
    for (const r of all)
      chain = crypto.createHash('sha256').update(JSON.stringify([chain, Number(r.id), String(r.actor ?? ''), String(r.action ?? 'unknown'), String(r.target_type ?? ''), String(r.target_id ?? ''), r.reason ? String(r.reason) : null, String(r.created_at ?? '')])).digest('hex')
    const integrity = await (await http.get('/api/operator/audit-logs/integrity', { actingAs: viewer })).json() as { totalRecords: number, chainDigestSha256: string, lastRecordId: number, actionCounts: Record<string, number> }
    expect(integrity.totalRecords).toBe(all.length)
    expect(integrity.chainDigestSha256).toBe(chain)
    expect(integrity.lastRecordId).toBe(Number(all[all.length - 1]!.id))
    expect(integrity.actionCounts['paging.odd']).toBe(1050)

    const before = new Set(fs.readdirSync(os.tmpdir()).filter(name => name.startsWith('guardian-audit-')))
    const archRes = await http.get('/api/operator/audit-logs/archive', { actingAs: viewer })
    const lines = (await archRes.text()).trimEnd().split('\n')
    expect(lines).toHaveLength(all.length)
    expect(Number(archRes.headers.get('x-guardian-record-count'))).toBe(all.length)
    expect(JSON.parse(lines[lines.length - 1]!).id).toBe(Number(all[all.length - 1]!.id))
    // The archive's file is gone once it has been read.
    expect(fs.readdirSync(os.tmpdir()).filter(name => name.startsWith('guardian-audit-') && !before.has(name))).toEqual([])

    // Only what was recorded before the bound, whatever page it sits on.
    const bounded = await http.get(`/api/operator/audit-logs/archive?before=${new Date(t0 + 1500 * 60_000).toISOString()}`, { actingAs: viewer })
    const boundedLines = (await bounded.text()).trimEnd().split('\n')
    expect(boundedLines.filter(line => line.includes('paging@example.test'))).toHaveLength(1500)
    expect(Number(bounded.headers.get('x-guardian-record-count'))).toBe(boundedLines.length)
    expect((await http.get('/api/operator/audit-logs/archive?before=yesterday', { actingAs: viewer })).status).toBe(422)
  })
})
