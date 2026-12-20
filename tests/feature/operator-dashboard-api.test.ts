import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { correlateEvents } from '../../app/Guardian/correlation'
import { createEnrolmentToken, enrolHost, ingestCveExposure, ingestFindings, ingestScans, ingestWafEvents } from '../../app/Guardian/ingest'
import { computeHostRiskFromRecords, isHostStale, parseUtcMs } from '../../app/Guardian/risk-score'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe('risk scoring and cross-engine correlation (P10.12)', () => {
  it('computes an explainable per-host risk score and marks stale hosts', () => {
    const nowMs = Date.parse('2026-12-06T12:00:00Z')
    const staleRisk = computeHostRiskFromRecords({
      host: { id: 1, name: 'stale-box', enrolmentState: 'active', lastSeenAt: '2026-12-06T10:00:00Z' },
      findings: [
        { id: 10, title: 'Miner process running', check: 'proc.miner', severity: 'critical', suppressed: false },
        { id: 11, title: 'Suppressed note', check: 'ssh.port', severity: 'high', suppressed: true, suppression_expires_at: '2099-01-01T00:00:00Z' },
      ],
      exposures: [
        { id: 20, cve_id: 'CVE-2026-0001', package: 'openssl', installed_version: '3.0.1', severity: 'critical', kev: true },
      ],
      detections: [
        { id: 30, signature: 'Eicar-Test-Signature', path: '/tmp/eicar', severity: 'high', created_at: '2026-12-06T11:30:00Z' },
      ],
      wafEvents: [
        { id: 40, site: 'app.example', rule_id: 942100, anomaly_score: 10, action: 'logged', occurred_at: '2026-12-06T11:45:00Z' },
      ],
      staleThresholdMinutes: 30,
      nowMs,
    })

    expect(staleRisk.stale).toBe(true)
    expect(staleRisk.status).toBe('stale')
    // 100 - 20 (critical finding) - 25 (KEV) - 12 (high detection) - 2 (WAF anomaly) - 15 (stale) = 26
    expect(staleRisk.score).toBe(26)
    expect(staleRisk.penalties.length).toBe(5)
    expect(staleRisk.penalties.every(p => p.href.startsWith('/dashboard/'))).toBe(true)

    // Zone-less UTC strings written by SQLite / ORM must be parsed as UTC, never local timezone
    expect(parseUtcMs('2026-12-06T10:00:00.000')).toBe(Date.parse('2026-12-06T10:00:00.000Z'))
    expect(parseUtcMs('2026-12-06 10:00:00')).toBe(Date.parse('2026-12-06T10:00:00Z'))
    expect(isHostStale('2026-12-06T10:00:00.000', 30, nowMs).stale).toBe(true)
  })

  it('never ties together WAF events only because neither reported a client address', () => {
    // Rows stored before unknown addresses were kept as null carry 0.0.0.0 instead.
    const waf = (id: number, hostId: number, clientIp: string | null) => ({ id, hostId, site: `site-${hostId}.example`, ruleId: 942100, anomalyScore: 20, action: 'blocked', clientIp, method: 'GET', path: '/', occurredAt: '2026-12-06T11:00:00Z' })
    const hosts = [{ id: 1, name: 'a' }, { id: 2, name: 'b' }, { id: 3, name: 'c' }]
    const incidents = correlateEvents({ hosts, detections: [], wafEvents: [waf(1, 1, null), waf(2, 2, '0.0.0.0'), waf(3, 3, '0.0.0.0')], findings: [], windowMinutes: 30 })
    expect(incidents.length).toBe(3)
    expect(incidents.every(i => i.sourceIps.length === 0 && i.suggestedBlocklist.length === 0)).toBe(true)
  })

  it('groups a malicious upload, WAF hits, and persistence finding into one correlated incident with a blocklist proposal', () => {
    const inputs: Parameters<typeof correlateEvents>[0] = {
      hosts: [{ id: 1, name: 'edge-1' }],
      detections: [{
        id: 101,
        hostId: 1,
        path: '/var/www/uploads/shell.php',
        signature: 'Php.Webshell.Generic',
        source: 'guardian',
        severity: 'high',
        sha256: 'a'.repeat(64),
        action: 'quarantined',
        createdAt: '2026-12-06T11:02:00Z',
      }],
      wafEvents: [
        {
          id: 201,
          hostId: 1,
          site: 'app.example',
          ruleId: 933100,
          anomalyScore: 10,
          action: 'logged',
          clientIp: '203.0.113.55',
          method: 'POST',
          path: '/upload',
          occurredAt: '2026-12-06T11:00:00Z',
        },
        {
          id: 202,
          hostId: 1,
          site: 'app.example',
          ruleId: 932100,
          anomalyScore: 12,
          action: 'logged',
          clientIp: '203.0.113.55',
          method: 'POST',
          path: '/upload',
          occurredAt: '2026-12-06T11:01:00Z',
        },
      ],
      findings: [{
        id: 301,
        hostId: 1,
        check: 'persistence.cron_download',
        category: 'persistence',
        severity: 'high',
        title: 'New cron job executes from /tmp',
        open: true,
        lastSeenAt: '2026-12-06T11:05:00Z',
      }],
      windowMinutes: 30,
    }
    const incidents = correlateEvents(inputs)

    expect(incidents.length).toBe(1)
    const inc = incidents[0]!
    // Named after its earliest event, and unchanged when later events join it or a separate
    // incident appears ahead of it in the list.
    expect(inc.id).toBe('inc-waf-201')
    const later = correlateEvents({
      ...inputs,
      hosts: [...inputs.hosts, { id: 2, name: 'edge-2' }],
      detections: [...inputs.detections, { ...inputs.detections[0]!, id: 102, path: '/var/www/uploads/shell2.php', sha256: 'b'.repeat(64), createdAt: '2026-12-06T11:10:00Z' }],
      findings: [...inputs.findings, { ...inputs.findings[0]!, id: 401, hostId: 2, title: 'Rootkit module loaded', severity: 'critical', lastSeenAt: '2026-12-06T10:00:00Z' }],
    })
    expect(later.map(i => i.id).sort()).toEqual(['inc-find-401', 'inc-waf-201'])
    expect(later.find(i => i.id === 'inc-waf-201')!.eventCount).toBe(5)

    // A second engine raises the severity one step, not straight to critical.
    const mediumOnly = correlateEvents({
      ...inputs,
      detections: [{ ...inputs.detections[0]!, severity: 'medium' }],
      wafEvents: [{ ...inputs.wafEvents[0]!, anomalyScore: 1, action: 'blocked' }],
      findings: [],
    })
    expect(mediumOnly.length).toBe(1)
    expect(mediumOnly[0]!.severity).toBe('high')

    expect(inc.engines.sort()).toEqual(['files', 'host', 'waf'])
    expect(inc.severity).toBe('critical')
    expect(inc.timeline.length).toBe(4)
    expect(inc.sourceIps).toEqual(['203.0.113.55'])
    expect(inc.suggestedBlocklist.length).toBe(1)
    expect(inc.suggestedBlocklist[0]!.tsCloudDdosSnippet).toContain('203.0.113.55/32')
  })
})

describe.skipIf(onPostgres)('operator dashboard API routes (P10.06-P10.14)', () => {
  const role = config.auth?.adminRole === false ? null : { name: config.auth?.adminRole?.name ?? 'admin', guard: config.auth?.adminRole?.guard ?? 'web' }
  let operator: { id: number }
  let member: { id: number }
  let hostId: number
  let hostCredential: string

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'Dash Operator', email: 'dash-ops@example.com', password: 'Correct-horse-9-battery' }) as { id: number }
    member = await User.create({ name: 'Dash Member', email: 'dash-member@example.com', password: 'Correct-horse-9-battery' }) as { id: number }
    if (role) {
      if (!await findRole(role.name, role.guard))
        await createRole(role.name, role.guard)
      await assignRole(operator.id, role.name, role.guard)
    }

    const token = createEnrolmentToken('dash-api-test', 2)
    const enrolled = enrolHost({ token, name: 'dash-api-host-1', platform: 'linux', role: 'server' })
    hostId = enrolled.hostId
    hostCredential = enrolled.credential
    const host = Host.find(hostId)!

    ingestScans(host, [{
      scanKey: 'dash-scan-1',
      target: '/var/www/uploads',
      trigger: 'upload',
      startedAt: '2026-12-06T11:00:00Z',
      finishedAt: '2026-12-06T11:00:05Z',
      files: 12,
      bytes: 4096,
      detections: [{
        path: '/var/www/uploads/eicar.com',
        signature: 'Eicar-Test-Signature',
        source: 'clamav',
        severity: 'high',
        sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
        action: 'quarantined',
        quarantine: { storedAt: '/var/lib/guardian/quarantine/eicar.quar', size: 68 },
      }],
    }])

    ingestFindings(host, [{
      findingKey: 'ssh.password_auth:/etc/ssh/sshd_config',
      check: 'ssh.password_auth',
      category: 'hardening',
      severity: 'high',
      title: 'SSH password authentication is enabled',
      remediation: 'Set PasswordAuthentication no in /etc/ssh/sshd_config',
      seenAt: '2026-12-06T11:02:00Z',
    }])

    ingestCveExposure(host, {
      inventoryRun: 'dash-cve-run-1',
      exposures: [
        { package: 'lodash', ecosystem: 'npm', installedVersion: '4.17.20', fixedVersion: '4.17.21', cveId: 'CVE-2021-23337', cvss: 7.2, severity: 'high', kev: false },
        { package: 'openssl', ecosystem: 'dpkg', installedVersion: '3.0.1-1', fixedVersion: '3.0.13-1', cveId: 'CVE-2026-99999', cvss: 8.8, severity: 'high', kev: true, kevDueDate: '2026-12-30' },
        { package: 'zlib', ecosystem: 'dpkg', installedVersion: '1.2.11', fixedVersion: '1.2.13', cveId: 'CVE-2022-37434', cvss: 9.8, severity: 'critical', kev: false },
      ],
    })

    ingestWafEvents(host, [{
      eventId: 'dash-waf-1',
      occurredAt: '2026-12-06T11:01:00Z',
      site: 'api.example',
      ruleId: 942100,
      anomalyScore: 10,
      action: 'logged',
      clientIp: '198.51.100.77',
      method: 'POST',
      path: '/login',
      messages: ['SQL Injection Attack Detected'],
    }])
  })

  it('enforces operator RBAC on operator endpoints', async () => {
    expect((await http.get('/api/operator/overview')).status).toBe(401)
    expect((await http.get('/api/operator/overview', { actingAs: member })).status).toBe(403)
    const ok = await http.get('/api/operator/overview', { actingAs: operator })
    expect(ok.status).toBe(200)
    const body = await ok.json<{ fleetScore: number, kevExposures: number }>()
    expect(body.fleetScore).toBeGreaterThanOrEqual(0)
    expect(body.kevExposures).toBeGreaterThanOrEqual(1)
  })

  it('filters detections, exports CSV, and enforces quarantine confirmation + override + host ack loop', async () => {
    const detRes = await http.get('/api/operator/detections?source=clamav&groupBy=signature', { actingAs: operator })
    expect(detRes.status).toBe(200)
    const detBody = await detRes.json<{ items: Array<{ id: number }>, grouped: Array<{ signature: string, count: number }> }>()
    expect(detBody.items.length).toBeGreaterThanOrEqual(1)
    expect(detBody.grouped.some(g => g.signature === 'Eicar-Test-Signature')).toBe(true)

    const csvRes = await http.get('/api/operator/detections?format=csv', { actingAs: operator })
    expect(csvRes.status).toBe(200)
    expect(await csvRes.text()).toContain('Eicar-Test-Signature')

    const qRes = await http.get(`/api/operator/quarantine?hostId=${hostId}`, { actingAs: operator })
    const qBody = await qRes.json<{ items: Array<{ id: number, state: string }> }>()
    expect(qBody.items.length).toBe(1)
    const qId = qBody.items[0]!.id

    // Refuses restore without confirmation
    const noConf = await http.post('/api/operator/quarantine/restore', {
      actingAs: operator,
      body: { ids: [qId], confirmed: false, expectedCount: 1 },
    })
    expect(noConf.status).toBe(422)

    // Refuses restore without overrideSignature on matching signature
    const noOverride = await http.post('/api/operator/quarantine/restore', {
      actingAs: operator,
      body: { ids: [qId], confirmed: true, expectedCount: 1 },
    })
    expect(noOverride.status).toBe(422)

    // Queues restore command with explicit override and reason
    const queued = await http.post('/api/operator/quarantine/restore', {
      actingAs: operator,
      body: { ids: [qId], confirmed: true, expectedCount: 1, overrideSignature: true, reason: 'Verified EICAR drill' },
    })
    expect(queued.status).toBe(200)
    const qResult = await queued.json<{ commandIds: number[] }>()
    expect(qResult.commandIds.length).toBe(1)

    // While the restore waits for the host, the item takes no second command, not even a delete.
    const second = await http.post('/api/operator/quarantine/delete', {
      actingAs: operator,
      body: { ids: [qId], confirmed: true, expectedCount: 1, reason: 'Changed my mind' },
    })
    expect(second.status).toBe(409)
    const doubled = await http.post('/api/operator/quarantine/restore', {
      actingAs: operator,
      body: { ids: [qId, qId], confirmed: true, expectedCount: 2, overrideSignature: true, reason: 'Verified EICAR drill' },
    })
    expect(doubled.status).toBe(422)
    expect(HostCommand.where('host_id', hostId).where('kind', 'quarantine_delete').count()).toBe(0)

    // An item no enrolled host holds would wait for an agent forever: refused, and left as it was.
    const orphan = QuarantineItem.create({ storedAt: 'quarantine/orphan.quar', originalPath: '/tmp/orphan.bin', size: 1, state: 'held' })
    const hostless = await http.post('/api/operator/quarantine/delete', {
      actingAs: operator,
      body: { ids: [Number(orphan.id)], confirmed: true, expectedCount: 1, reason: 'cleanup' },
    })
    expect(hostless.status).toBe(409)
    expect(QuarantineItem.find(Number(orphan.id))!.deletedBy ?? null).toBeNull()

    // Host polls commands and acknowledges completion -> QuarantineItem flips to restored
    const poll = await http.get('/api/hosts/commands', { headers: { Authorization: `Bearer ${hostCredential}` } })
    expect(poll.status).toBe(200)
    const pollBody = await poll.json<{ commands: Array<{ id: number, kind: string }> }>()
    expect(pollBody.commands.some(c => c.id === qResult.commandIds[0])).toBe(true)

    const ack = await http.post(`/api/hosts/commands/${qResult.commandIds[0]}/ack`, {
      headers: { Authorization: `Bearer ${hostCredential}` },
      body: { status: 'completed', result: { restored: true } },
    })
    expect(ack.status).toBe(200)

    const qAfter = await http.get(`/api/operator/quarantine?hostId=${hostId}`, { actingAs: operator })
    const qAfterBody = await qAfter.json<{ items: Array<{ id: number, state: string }> }>()
    expect(qAfterBody.items[0]!.state).toBe('restored')
  })

  it('orders CVEs KEV-first, suppresses findings with host policy sync, guards MalwareBazaar, and assigns policies', async () => {
    // 1. CVE KEV-first ordering (CVE-2026-99999 with KEV=true & CVSS 8.8 MUST precede CVE-2022-37434 with KEV=false & CVSS 9.8)
    const cveRes = await http.get('/api/operator/cves', { actingAs: operator })
    expect(cveRes.status).toBe(200)
    const cveBody = await cveRes.json<{ items: Array<{ cveId: string, kev: boolean, cvss: number }> }>()
    const kevIdx = cveBody.items.findIndex(c => c.cveId === 'CVE-2026-99999')
    const nonKevIdx = cveBody.items.findIndex(c => c.cveId === 'CVE-2022-37434')
    expect(kevIdx).toBeGreaterThanOrEqual(0)
    expect(nonKevIdx).toBeGreaterThan(kevIdx)

    // 2. Suppress host finding and verify host policy endpoint reflects it
    const hostDetail = await (await http.get(`/api/operator/hosts/${hostId}`, { actingAs: operator })).json<{
      findingsByCategory: Record<string, Array<{ id: number }>>
    }>()
    const findingId = hostDetail.findingsByCategory.hardening![0]!.id
    // A reason longer than a host's policy holds is refused, so policy sync cannot break on it.
    const tooLong = await http.post(`/api/operator/findings/${findingId}/suppress`, {
      actingAs: operator,
      body: { reason: 'x'.repeat(1001) },
    })
    expect(tooLong.status).toBe(422)
    // A reason that is not text is refused too, rather than stored as "[object Object]".
    const notText = await http.post(`/api/operator/findings/${findingId}/suppress`, {
      actingAs: operator,
      body: { reason: { text: 'Temporary bastion migration' } },
    })
    expect(notText.status).toBe(422)
    const sup = await http.post(`/api/operator/findings/${findingId}/suppress`, {
      actingAs: operator,
      body: { reason: 'Temporary bastion migration', expiresAt: '2099-01-01T00:00:00Z' },
    })
    expect(sup.status).toBe(200)

    // 3. MalwareBazaar guard: stays off without key + terms acceptance
    const mbNoKey = await http.post('/api/operator/feeds/malwarebazaar', {
      actingAs: operator,
      body: { enabled: true },
    })
    expect(mbNoKey.status).toBe(422)

    const mbNoTerms = await http.post('/api/operator/feeds/malwarebazaar', {
      actingAs: operator,
      body: { enabled: true, apiKey: 'mb-valid-test-key-1234', termsAccepted: false },
    })
    expect(mbNoTerms.status).toBe(422)

    const mbOk = await http.post('/api/operator/feeds/malwarebazaar', {
      actingAs: operator,
      body: { enabled: true, apiKey: 'mb-valid-test-key-1234', termsAccepted: true },
    })
    expect(mbOk.status).toBe(200)

    // 4. Create, diff, and assign a policy -> host receives it via /api/hosts/policy
    const createdPolicy = await http.post('/api/operator/policies', {
      actingAs: operator,
      body: { name: 'strict-servers', surfaces: ['uploads', 'mail', 'realtime'], failClosed: true, exclusions: ['**/cache/**'] },
    })
    expect(createdPolicy.status).toBe(201)
    const polId = (await createdPolicy.json<{ policy: { id: number } }>()).policy.id

    const diffRes = await http.post(`/api/operator/policies/${polId}/diff`, {
      actingAs: operator,
      body: { name: 'strict-servers', surfaces: ['uploads', 'mail', 'realtime'], failClosed: false, exclusions: ['**/cache/**'] },
    })
    expect(diffRes.status).toBe(200)
    expect((await diffRes.json<{ changes: Array<{ field: string }> }>()).changes.some(c => c.field === 'failClosed')).toBe(true)

    const assignRes = await http.post(`/api/operator/policies/${polId}/assign`, {
      actingAs: operator,
      body: { targetType: 'host', targetValue: String(hostId) },
    })
    expect(assignRes.status).toBe(200)

    const hostPolRes = await http.get('/api/hosts/policy', { headers: { Authorization: `Bearer ${hostCredential}` } })
    expect(hostPolRes.status).toBe(200)
    const hostPol = await hostPolRes.json<{ policy: { name: string }, suppressions: Array<{ findingKey: string }> }>()
    expect(hostPol.policy.name).toBe('strict-servers')
    expect(hostPol.suppressions.some(s => s.findingKey === 'ssh.password_auth:/etc/ssh/sshd_config')).toBe(true)
  })
})
