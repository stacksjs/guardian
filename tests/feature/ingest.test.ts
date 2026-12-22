import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { FINDING_CATEGORIES, PACKAGE_ECOSYSTEMS } from '../../packages/core/src/report'
import { freshDatabase } from '../support/database'
import {
  authenticateHost,
  createEnrolmentToken,
  enrolHost,
  ingestCveExposure,
  ingestFindings,
  ingestScans,
  ingestWafEvents,
  parseEnrolmentTokenRequest,
  parseInstant,
  parseOcsf,
  parseWafEvents,
  revokeHost,
  rotateCredential,
} from '../../app/Guardian/ingest'

beforeAll(async () => {
  await freshDatabase()
})

/**
 * The instant a stored datetime names. SQLite hands back text holding UTC without a zone suffix;
 * Postgres hands back a Date.
 */
function utc(value: unknown): number {
  if (value instanceof Date)
    return value.getTime()
  const text = String(value).replace(' ', 'T')
  return Date.parse(/(?:Z|[+-]\d{2}:?\d{2})$/.test(text) ? text : `${text}Z`)
}

function enrol(name: string) {
  return enrolHost({ token: createEnrolmentToken('test'), name, platform: 'linux', role: 'server', agentVersion: '0.1.0' })
}

describe('host enrolment', () => {
  it('exchanges a token for a credential that authenticates the host', () => {
    const { hostId, credential } = enrol('box-1')
    expect(credential.startsWith('gdh_')).toBe(true)
    expect(authenticateHost(credential)?.id).toBe(hostId)
    // Only the hash is stored.
    expect(JSON.stringify(Host.find(hostId))).not.toContain(credential)
  })

  it('refuses a token that was already used', () => {
    const token = createEnrolmentToken()
    enrolHost({ token, name: 'box-2', platform: 'linux' })
    expect(() => enrolHost({ token, name: 'box-3', platform: 'linux' })).toThrow('not valid')
  })

  it('refuses an expired or unknown token and a duplicate name', () => {
    const expired = createEnrolmentToken('expiring', 1)
    db.updateTable('enrolment_tokens').set({ expires_at: new Date(Date.now() - 60_000).toISOString() }).where('label', '=', 'expiring').execute()
    expect(() => enrolHost({ token: expired, name: 'box-4', platform: 'linux' })).toThrow('expired')
    expect(() => enrolHost({ token: 'gde_nope', name: 'box-5', platform: 'linux' })).toThrow('not valid')
    expect(() => enrolHost({ token: createEnrolmentToken(), name: 'box-1', platform: 'linux' })).toThrow('already enrolled')
  })

  it('enrols a revoked host\'s name again into that host, and refuses a node id another host holds', () => {
    const first = enrol('box-reborn')
    const nodeId = Host.find(first.hostId)!.nodeId
    expect(() => enrolHost({ token: createEnrolmentToken(), name: 'box-elsewhere', platform: 'linux', nodeId })).toThrow(`Node id ${nodeId} already belongs to host box-reborn`)

    revokeHost(first.hostId)
    const again = enrolHost({ token: createEnrolmentToken(), name: 'box-reborn', platform: 'macos', role: 'desktop' })
    // The same host, active again under a new credential, with its node id kept.
    expect(again.hostId).toBe(first.hostId)
    expect(again.nodeId).toBe(nodeId)
    expect(authenticateHost(first.credential)).toBeNull()
    expect(authenticateHost(again.credential)?.id).toBe(first.hostId)
    const host = Host.find(first.hostId)!
    expect([host.enrolmentState, host.platform, host.role, host.revokedAt]).toEqual(['active', 'macos', 'desktop', null])
    expect(() => enrolHost({ token: createEnrolmentToken(), name: 'box-reborn', platform: 'linux' })).toThrow('already enrolled')
  })

  // Only SQLite databases have such hosts: node_id was added there as a nullable column, while the
  // Postgres schema has required it from its first migration.
  it.skipIf(config.database?.default === 'postgres')('gives a host enrolled before node ids existed a node id of its own when it enrols again', () => {
    const legacy = ['box-legacy-1', 'box-legacy-2'].map((name) => {
      const { hostId } = enrol(name)
      revokeHost(hostId)
      // As a host enrolled before the node_id column was added has it.
      db.updateTable('hosts').set({ node_id: null }).where('id', '=', hostId).execute()
      return hostId
    })
    const nodeIds = legacy.map((hostId) => {
      const again = enrolHost({ token: createEnrolmentToken(), name: String(Host.find(hostId)!.name), platform: 'linux' })
      expect(again.hostId).toBe(hostId)
      return again.nodeId
    })
    // Not the text "null", which the second host would then be refused as already taken.
    expect(nodeIds.every(id => /^[0-9a-f-]{36}$/.test(id))).toBe(true)
    expect(new Set(nodeIds).size).toBe(2)
  })

  it('checks what an operator asks of an enrolment token', () => {
    expect(parseEnrolmentTokenRequest({})).toEqual({ label: null, ttlHours: 24 })
    expect(parseEnrolmentTokenRequest({ label: 'rack-4', ttlHours: 720 })).toEqual({ label: 'rack-4', ttlHours: 720 })
    expect(() => parseEnrolmentTokenRequest({ ttlHours: 'abc' })).toThrow('ttlHours must be a whole number from 1 to 720')
    expect(() => parseEnrolmentTokenRequest({ ttlHours: 0 })).toThrow('ttlHours must be')
    expect(() => parseEnrolmentTokenRequest({ ttlHours: 721 })).toThrow('ttlHours must be')
    expect(() => parseEnrolmentTokenRequest({ label: 7 })).toThrow('label must be a string')
    expect(() => parseEnrolmentTokenRequest([])).toThrow('must be a JSON object')
  })

  it('stops honouring a rotated or revoked credential', () => {
    const { hostId, credential } = enrol('box-6')
    const next = rotateCredential(hostId)
    expect(authenticateHost(credential)).toBeNull()
    expect(authenticateHost(next)?.id).toBe(hostId)
    revokeHost(hostId)
    expect(authenticateHost(next)).toBeNull()
    expect(authenticateHost('not-a-credential')).toBeNull()
  })
})

describe('ingest is idempotent', () => {
  it('stores a scan once and skips its replay', () => {
    const host = authenticateHost(enrol('scan-host').credential)!
    const batch = [{ scanKey: 's-1', target: '/var/www', startedAt: '2026-11-17T10:00:00Z', files: 10, bytes: 1000, detections: [{ path: '/var/www/x.php', signature: 'Php.Webshell.X-1-0', severity: 'critical', action: 'quarantined' }] }]
    expect(ingestScans(host, batch)).toEqual({ created: 1, replayed: 0 })
    expect(ingestScans(host, batch)).toEqual({ created: 0, replayed: 1 })
    const scan = Scan.where('host_id', host.id).where('scan_key', 's-1').first()!
    expect(scan.infected).toBe(1)
    expect(Detection.where('scan_id', scan.id).count()).toBe(1)
  })

  it('stores a scan larger than 2 GiB', () => {
    const host = authenticateHost(enrol('big-scan-host').credential)!
    ingestScans(host, [{ scanKey: 's-big', target: '/', startedAt: '2026-11-17T10:00:00Z', files: 1, bytes: 3_000_000_000, detections: [] }])
    expect(Number(Scan.where('host_id', host.id).where('scan_key', 's-big').first()!.bytes)).toBe(3_000_000_000)
  })

  it('updates a repeated finding instead of duplicating it', () => {
    const host = authenticateHost(enrol('finding-host').credential)!
    const finding = { findingKey: 'process.tmp_executable:/tmp/x', check: 'process.tmp_executable', category: 'malware', severity: 'high', title: 'Executable running from /tmp', seenAt: '2026-11-17T10:00:00Z' }
    expect(ingestFindings(host, [finding])).toEqual({ created: 1, updated: 0, resolved: 0 })
    expect(ingestFindings(host, [{ ...finding, seenAt: '2026-11-17T11:00:00Z' }])).toEqual({ created: 0, updated: 1, resolved: 0 })
    const rows = Finding.where('host_id', host.id).get()
    expect(rows.length).toBe(1)
    expect(utc(rows[0]!.lastSeenAt)).toBe(Date.parse('2026-11-17T11:00:00Z'))
    expect(utc(rows[0]!.firstSeenAt)).toBe(Date.parse('2026-11-17T10:00:00Z'))
    // One stored form, whichever write produced it.
    expect(String(rows[0]!.lastSeenAt).length).toBe(String(rows[0]!.firstSeenAt).length)
  })

  it('resolves a finding only when a check that ran to the end stops reporting it', () => {
    const host = authenticateHost(enrol('resolving-host').credential)!
    const cron = { findingKey: 'persistence.cron:/etc/cron.d/a', check: 'persistence.cron', category: 'persistence', severity: 'high', title: 'cron downloads a script' }
    const cronHeld = { ...cron, findingKey: 'persistence.cron:/etc/cron.d/b' }
    const ssh = { findingKey: 'ssh.password_auth:sshd', check: 'ssh.password_auth', category: 'hardening', severity: 'medium', title: 'SSH allows passwords' }
    ingestFindings(host, [cron, cronHeld, ssh])
    const state = () => Object.fromEntries(Finding.where('host_id', host.id).get().map(f => [f.findingKey, f.resolvedAt ? 'resolved' : 'open']))

    // Without coverage the report cannot say which checks ran, so nothing resolves.
    expect(ingestFindings(host, [])).toEqual({ created: 0, updated: 0, resolved: 0 })
    expect(Object.values(state()).every(s => s === 'open')).toBe(true)

    // The cron check ran fully and no longer reports either cron finding, but the host's own
    // suppressions held one back; the SSH check did not run, so its finding stands.
    expect(ingestFindings(host, [], { completedChecks: ['persistence.cron'], suppressedKeys: [cronHeld.findingKey] }))
      .toEqual({ created: 0, updated: 0, resolved: 1 })
    expect(state()).toEqual({ [cron.findingKey]: 'resolved', [cronHeld.findingKey]: 'open', [ssh.findingKey]: 'open' })

    // Reported again, it is open again.
    expect(ingestFindings(host, [cron], { completedChecks: ['persistence.cron'], suppressedKeys: [cronHeld.findingKey] }))
      .toEqual({ created: 0, updated: 1, resolved: 0 })
    expect(state()[cron.findingKey]).toBe('open')

    expect(() => ingestFindings(host, [], { completedChecks: 'persistence.cron' })).toThrow('completedChecks must be an array')
    expect(() => ingestFindings(host, [], { completedChecks: [7] })).toThrow('completedChecks[0] must be a string')
  })

  it('lets a report that arrives late change nothing a later run settled', () => {
    const host = authenticateHost(enrol('late-findings-host').credential)!
    const finding = (name: string) => ({ findingKey: `late.check:${name}`, check: 'late.check', category: 'hardening', severity: 'high', title: name })
    const stored = (): Record<string, { open: boolean, title: string }> => Object.fromEntries(Finding.where('host_id', host.id).get().map(f => [String(f.findingKey).split(':')[1], { open: !f.resolvedAt, title: String(f.title) }]))
    const covered = { completedChecks: ['late.check'] }

    ingestFindings(host, [finding('fixed'), finding('kept')], { ...covered, ageSeconds: 7200 })
    // The later run arrives first: one is fixed, one is still there under a new title, one is new.
    ingestFindings(host, [{ ...finding('kept'), title: 'kept, reworded' }, finding('new')], covered)
    const settled = { fixed: { open: false, title: 'fixed' }, kept: { open: true, title: 'kept, reworded' }, new: { open: true, title: 'new' } }
    expect(stored()).toEqual(settled)

    // The run between them was queued offline for an hour. It saw `fixed` and `gone`, and not `new`.
    expect(ingestFindings(host, [finding('fixed'), finding('kept'), finding('gone')], { ...covered, ageSeconds: 3600 }))
      .toEqual({ created: 1, updated: 0, resolved: 0 })
    // `gone` was there an hour ago and is not now, so it is kept as resolved, not raised.
    expect(stored()).toEqual({ ...settled, gone: { open: false, title: 'gone' } })

    // The next run is ordered after both, and a finding that comes back is open again.
    ingestFindings(host, [finding('fixed')], covered)
    expect(Object.entries(stored()).filter(([, f]) => f.open).map(([name]) => name)).toEqual(['fixed'])
    expect(() => ingestFindings(host, [], { ageSeconds: 'old' })).toThrow('ageSeconds must be a non-negative integer')
  })

  it('stores every category and ecosystem zav reports', () => {
    const host = authenticateHost(enrol('zav-vocabulary-host').credential)!
    const findings = FINDING_CATEGORIES.map(category => ({ findingKey: `t.${category}:x`, check: `t.${category}`, category, severity: 'low', title: `A ${category} finding` }))
    expect(ingestFindings(host, findings)).toEqual({ created: FINDING_CATEGORIES.length, updated: 0, resolved: 0 })
    const exposures = PACKAGE_ECOSYSTEMS.map(ecosystem => ({ package: `p-${ecosystem}`, ecosystem, installedVersion: '1.0', cveId: 'CVE-2026-0100', severity: 'medium', kev: false }))
    expect(ingestCveExposure(host, { inventoryRun: 'vocab', exposures })).toEqual({ stored: PACKAGE_ECOSYSTEMS.length, duplicates: 0, superseded: false })
  })

  it('replaces CVE exposure per inventory run', () => {
    const host = authenticateHost(enrol('cve-host').credential)!
    const exposure = { package: 'openssl', ecosystem: 'dpkg', installedVersion: '3.0.1', cveId: 'CVE-2026-0001', severity: 'high', kev: true }
    ingestCveExposure(host, { inventoryRun: 'r1', exposures: [exposure, { ...exposure, cveId: 'CVE-2026-0002' }] })
    ingestCveExposure(host, { inventoryRun: 'r1', exposures: [exposure, { ...exposure, cveId: 'CVE-2026-0002' }] })
    expect(CveExposure.where('host_id', host.id).count()).toBe(2)
    ingestCveExposure(host, { inventoryRun: 'r2', exposures: [exposure] })
    expect(CveExposure.where('host_id', host.id).count()).toBe(1)
  })

  it('ignores a CVE inventory that arrives after a later one, even an empty later one', () => {
    const host = authenticateHost(enrol('late-cve-host').credential)!
    const exposure = { package: 'openssl', ecosystem: 'dpkg', installedVersion: '3.0.1', cveId: 'CVE-2026-0001', severity: 'high', kev: false }
    ingestCveExposure(host, { inventoryRun: 'patched', exposures: [] })
    expect(ingestCveExposure(host, { inventoryRun: 'before-patch', exposures: [exposure], ageSeconds: 3600 })).toEqual({ stored: 0, duplicates: 0, superseded: true })
    expect(CveExposure.where('host_id', host.id).count()).toBe(0)
    expect(ingestCveExposure(host, { inventoryRun: 'reintroduced', exposures: [exposure] })).toEqual({ stored: 1, duplicates: 0, superseded: false })
  })

  it('keeps one CVE in the same package from two ecosystems or in two versions, and counts what it kept', () => {
    const host = authenticateHost(enrol('cve-twins-host').credential)!
    const exposure = { package: 'lodash', ecosystem: 'npm', installedVersion: '4.17.20', cveId: 'CVE-2021-23337', severity: 'high', kev: false }
    const result = ingestCveExposure(host, { inventoryRun: 'twins', exposures: [
      exposure,
      { ...exposure, installedVersion: '4.17.15' },
      { ...exposure, ecosystem: 'other' },
      exposure,
    ] })
    expect(result).toEqual({ stored: 3, duplicates: 1, superseded: false })
    expect(CveExposure.where('host_id', host.id).count()).toBe(3)
  })

  it('stores the KEV flag and a fractional CVSS score as sent', () => {
    const host = authenticateHost(enrol('cve-values-host').credential)!
    const exposure = { package: 'openssl', ecosystem: 'dpkg', installedVersion: '3.0.1', severity: 'critical' }
    ingestCveExposure(host, { inventoryRun: 'r1', exposures: [{ ...exposure, cveId: 'CVE-2026-0003', cvss: 9.8, kev: true }, { ...exposure, cveId: 'CVE-2026-0004', cvss: 4.3, kev: false }] })
    const rows = CveExposure.where('host_id', host.id).orderBy('cve_id', 'asc').get()
    expect(rows.map(row => [Boolean(row.kev), Number(row.cvss)])).toEqual([[true, 9.8], [false, 4.3]])
  })

  it('deduplicates WAF events by event id, and ingests 10k in under 2 seconds', () => {
    const host = authenticateHost(enrol('waf-host').credential)!
    const events = parseWafEvents(Array.from({ length: 10_000 }, (_, i) => ({
      eventId: `e-${i}`,
      occurredAt: '2026-11-17T10:00:00Z',
      site: 'example.test',
      ruleId: 942100,
      anomalyScore: 5,
      action: 'logged',
      clientIp: '203.0.113.7',
      method: 'GET',
      path: `/search?q=${i}`,
      messages: ['SQL Injection Attack Detected'],
    })))
    const started = performance.now()
    expect(ingestWafEvents(host, events)).toEqual({ stored: 10_000, duplicates: 0 })
    const elapsed = performance.now() - started
    expect(elapsed).toBeLessThan(2000)
    expect(ingestWafEvents(host, events.slice(0, 100))).toEqual({ stored: 0, duplicates: 100 })
  })

  it('accepts zig-waf OCSF lines from the ts-cloud forwarder', () => {
    const line = JSON.stringify({
      class_uid: 6004,
      time: 1763373600000,
      metadata: { uid: 'tx-1' },
      disposition_id: 2,
      http_request: { http_method: 'POST', url: { hostname: 'shop.example.test', path: '/login' } },
      src_endpoint: { ip: '198.51.100.4' },
      enrichments: [{ name: 'SQL Injection Attack Detected', data: { id: 942100 } }],
      unmapped: { anomaly_score: 10 },
    })
    const { events, skipped } = parseOcsf(`${line}\nnot json\n${JSON.stringify({ class_uid: 1 })}\n`)
    expect(skipped).toBe(2)
    expect(events).toEqual([{
      eventId: 'tx-1',
      occurredAt: new Date(1763373600000).toISOString(),
      site: 'shop.example.test',
      ruleId: 942100,
      anomalyScore: 10,
      action: 'blocked',
      clientIp: '198.51.100.4',
      method: 'POST',
      path: '/login',
      messages: ['SQL Injection Attack Detected'],
    }])
  })
})

describe('WAF events without a client address or an id', () => {
  it('stores no address instead of 0.0.0.0, and names an id-less OCSF line so a replay is a duplicate', () => {
    const host = authenticateHost(enrol('ocsf-no-ip-host').credential)!
    const line = JSON.stringify({ class_uid: 6004, http_request: { http_method: 'GET', url: { hostname: 'a.example.test', path: '/x' } }, unmapped: { anomaly_score: 20 } })
    const unspecified = JSON.stringify({ class_uid: 6004, time: 1763373600000, metadata: { uid: 'tx-zero' }, src_endpoint: { ip: '0.0.0.0' }, http_request: { url: { path: '/y' } } })
    const first = parseOcsf(`${line}\n${unspecified}\n`)
    expect(first.events.map(e => e.clientIp)).toEqual([null, null])
    expect(first.events[0]!.eventId).toMatch(/^ocsf-[0-9a-f]{64}$/)
    expect(ingestWafEvents(host, first.events)).toEqual({ stored: 2, duplicates: 0 })

    // The forwarder resends the same lines later: same ids, nothing stored twice.
    const replay = parseOcsf(`${line}\n${unspecified}\n`)
    expect(replay.events.map(e => e.eventId)).toEqual(first.events.map(e => e.eventId))
    expect(ingestWafEvents(host, replay.events)).toEqual({ stored: 0, duplicates: 2 })
    expect(WafEvent.where('host_id', host.id).get().map(e => e.clientIp ?? null)).toEqual([null, null])

    expect(parseWafEvents([{ eventId: 'no-ip', occurredAt: '2026-11-17T11:00:00Z', site: 's', anomalyScore: 0, action: 'passed', method: 'GET', path: '/' }])[0]!.clientIp).toBeNull()
  })
})

describe('WAF site names', () => {
  const event = (site: unknown) => ({ eventId: `site-${String(site)}`, occurredAt: '2026-11-17T11:00:00Z', site, anomalyScore: 0, action: 'passed', method: 'GET', path: '/' })

  it('takes a host name, with a port if any, and nothing else', () => {
    for (const site of ['shop.example.test', 'shop.example.test:8443', 'localhost', 'under_score.example', '[2001:db8::1]', '[2001:db8::1]:443', '192.0.2.10:80'])
      expect(parseWafEvents([event(site)])[0]!.site).toBe(site)
    for (const site of ['shop.example\nchore: injected', 'shop example', 'shop`.example', '<b>.example', 'a/b', 'shop.example:', 'shop.example:123456', '[not-v6]'])
      expect(() => parseWafEvents([event(site)])).toThrow('site must be a host name, with a port if any')
  })

  it('skips an OCSF line whose host name is not one, counting it', () => {
    const line = (hostname: string) => JSON.stringify({ class_uid: 6004, time: 1763373600000, metadata: { uid: `tx-${hostname}` }, http_request: { url: { hostname, path: '/' } } })
    const { events, skipped } = parseOcsf(`${line('ok.example.test')}\n${line('bad\nhost')}\n`)
    expect(events.map(e => e.site)).toEqual(['ok.example.test'])
    expect(skipped).toBe(1)
  })
})

describe('client timestamps', () => {
  it('reads an RFC 3339 date-time with a zone as the UTC instant it names', () => {
    expect(parseInstant('2026-11-17T16:30:00+05:30')).toBe('2026-11-17T11:00:00.000Z')
    expect(parseInstant('2026-11-17T06:00:00-0500')).toBe('2026-11-17T11:00:00.000Z')
    expect(parseInstant('2026-11-17 11:00:00.123456789z')).toBe('2026-11-17T11:00:00.123Z')
    expect(parseInstant('2026-11-17T11:00Z')).toBe('2026-11-17T11:00:00.000Z')
    expect(parseInstant('2024-02-29T00:00:00Z')).toBe('2024-02-29T00:00:00.000Z')
  })

  it('refuses a time without a zone, a date that does not exist, and anything else', () => {
    for (const value of ['2026-11-17T11:00:00', '2026-02-30T00:00:00Z', '2025-02-29T00:00:00Z', '2026-11-17T24:00:00Z', '2026-11-17T11:60:00Z', '2026-11-17T11:00:60Z', '2026-11-17T11:00:00+24:00', '0050-01-01T00:00:00Z', 'yesterday', '1763373600000', ''])
      expect(parseInstant(value)).toBeNull()
  })

  // Findings go through the model, which already converted offsets; this keeps it that way.
  it('stores a finding seen at an offset time as the same instant on every database', () => {
    const host = authenticateHost(enrol('offset-host').credential)!
    ingestFindings(host, [{ findingKey: 'k', check: 'c', category: 'hardening', severity: 'low', title: 't', seenAt: '2026-11-17T16:00:00+05:00' }])
    expect(utc(Finding.where('host_id', host.id).first()!.lastSeenAt)).toBe(Date.parse('2026-11-17T11:00:00Z'))
  })

  it('stores a WAF event at an offset time as the same instant on every database', () => {
    const host = authenticateHost(enrol('offset-waf-host').credential)!
    const events = parseWafEvents([{ eventId: 'tz-1', occurredAt: '2026-11-17T06:00:00-05:00', site: 'example.test', ruleId: null, anomalyScore: 0, action: 'passed', clientIp: '203.0.113.9', method: 'GET', path: '/' }])
    // The raw insert stores this text as it is, so SQLite alone would read an offset back correctly.
    expect(events[0]!.occurredAt).toBe('2026-11-17T11:00:00.000Z')
    ingestWafEvents(host, events)
    expect(utc(WafEvent.where('host_id', host.id).first()!.occurredAt)).toBe(Date.parse('2026-11-17T11:00:00Z'))
  })

  it('refuses a batch with a bad timestamp with a 422 before writing anything', () => {
    const host = authenticateHost(enrol('bad-time-host').credential)!
    // The good item comes first, so this also shows the transaction rolls it back.
    const scan = { target: '/', files: 0, bytes: 0, detections: [] }
    expect(() => ingestScans(host, [{ ...scan, scanKey: 's-ok', startedAt: '2026-11-17T10:00:00Z' }, { ...scan, scanKey: 's-bad', startedAt: 'not a date' }])).toThrow('startedAt must be an RFC 3339 date-time')
    const finding = { check: 'c', category: 'hardening', severity: 'low', title: 't' }
    expect(() => ingestFindings(host, [{ ...finding, findingKey: 'ok', seenAt: '2026-11-17T10:00:00Z' }, { ...finding, findingKey: 'bad', seenAt: '2026-02-30T00:00:00Z' }])).toThrow('seenAt must be an RFC 3339 date-time')
    expect(() => parseWafEvents([{ eventId: 'e', occurredAt: '2026-11-17T11:00:00', site: 's', anomalyScore: 0, action: 'passed', clientIp: '203.0.113.9', method: 'GET', path: '/' }])).toThrow('occurredAt must be an RFC 3339 date-time')
    expect(Scan.where('host_id', host.id).count()).toBe(0)
    expect(Finding.where('host_id', host.id).count()).toBe(0)
  })

  it('skips an OCSF line whose time is not an instant', () => {
    const base = { class_uid: 6004, http_request: { url: { path: '/' } } }
    const lines = [{ ...base, time: 'yesterday' }, { ...base, time: -1e15 }, { ...base, time: '2026-11-17T06:00:00-05:00', metadata: { uid: 'ok' } }].map(l => JSON.stringify(l)).join('\n')
    const { events, skipped } = parseOcsf(lines)
    expect(skipped).toBe(2)
    expect(events.map(e => e.occurredAt)).toEqual(['2026-11-17T11:00:00.000Z'])
  })
})
