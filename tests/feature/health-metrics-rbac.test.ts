import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { createEnrolmentToken, enrolHost, ingestCveExposure, ingestScans, ingestWafEvents } from '../../app/Guardian/ingest'
import { checkGuardianHealth, checkGuardianReadiness, renderPrometheusMetrics } from '../../app/Guardian/observability'
import { setSetting } from '../../app/Guardian/settings'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

async function createUserWithRole(email: string, roleName?: string) {
  const user = await User.create({
    name: email.split('@')[0],
    email,
    password: 'password-for-rbac-test',
  }) as { id: number }
  if (roleName) {
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole(roleName, guard))
      await createRole(roleName, guard)
    await assignRole(user.id, roleName, guard)
  }
  return user
}

describe.skipIf(onPostgres)('health probe, Prometheus metrics, and Viewer/Auditor RBAC (#53, #50)', () => {
  let operatorUser: { id: number }
  let viewerUser: { id: number }
  let auditorUser: { id: number }
  let plainUser: { id: number }
  let hostId = 0

  beforeAll(async () => {
    await freshDatabase()
    operatorUser = await createUserWithRole('operator-rbac@example.test', 'admin')
    viewerUser = await createUserWithRole('viewer-rbac@example.test', 'viewer')
    auditorUser = await createUserWithRole('auditor-rbac@example.test', 'auditor')
    plainUser = await createUserWithRole('plain-rbac@example.test')

    const token = createEnrolmentToken('rbac-host', 2)
    const enrolled = enrolHost({ token, name: 'obs-node-1', platform: 'linux', role: 'server' })
    hostId = enrolled.hostId
    const host = Host.find(hostId)!

    ingestScans(host, [{
      scanKey: 'obs-scan-1',
      target: '/var/tmp',
      trigger: 'manual',
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      files: 42,
      bytes: 1024,
      detections: [{
        path: '/var/tmp/eicar.com',
        signature: 'Eicar-Test-Signature',
        source: 'clamav',
        severity: 'high',
        sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
        action: 'quarantined',
        quarantine: { storedAt: '/var/lib/guardian/quarantine/eicar.quar', size: 68 },
      }, {
        path: '/var/tmp/eicar-copy.com',
        signature: 'Eicar-Test-Signature',
        source: 'clamav',
        severity: 'high',
        action: 'reported',
      }],
    }])
    ingestCveExposure(host, {
      inventoryRun: 'obs-inv-1',
      exposures: [
        { cveId: 'CVE-2026-9901', ecosystem: 'dpkg', package: 'openssl', installedVersion: '3.0.1', severity: 'critical', kev: true },
        { cveId: 'CVE-2026-9902', ecosystem: 'dpkg', package: 'curl', installedVersion: '8.5.0', severity: 'medium', kev: false },
        { cveId: 'CVE-2026-9903', ecosystem: 'dpkg', package: 'zlib', installedVersion: '1.2.11', severity: 'low', kev: false },
      ],
    })
    ingestWafEvents(host, [
      { eventId: 'obs-waf-1', site: 'api.example', ruleId: 942100, anomalyScore: 10, action: 'blocked', clientIp: '198.51.100.10', method: 'GET', path: '/items', messages: ['SQLi attempt'], occurredAt: new Date().toISOString() },
      { eventId: 'obs-waf-2', site: 'api.example', ruleId: 941100, anomalyScore: 5, action: 'logged', clientIp: '198.51.100.11', method: 'POST', path: '/search', messages: ['XSS probe'], occurredAt: new Date().toISOString() },
      { eventId: 'obs-waf-3', site: 'api.example', ruleId: 941100, anomalyScore: 3, action: 'logged', clientIp: '198.51.100.12', method: 'GET', path: '/', messages: [], occurredAt: new Date().toISOString() },
      { eventId: 'obs-waf-4', site: 'api.example', ruleId: 942100, anomalyScore: 12, action: 'blocked', clientIp: '198.51.100.13', method: 'GET', path: '/admin', messages: [], occurredAt: new Date().toISOString() },
      { eventId: 'obs-waf-5', site: 'api.example', ruleId: 942100, anomalyScore: 12, action: 'blocked', clientIp: '198.51.100.14', method: 'GET', path: '/admin', messages: [], occurredAt: new Date().toISOString() },
    ])
    db.insertInto('signature_feeds').values({
      name: 'ClamAV Main',
      source: 'clamav',
      version: '27401',
      enabled: true,
      last_updated_at: new Date(Date.now() - 1800_000).toISOString(),
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    }).execute()
  })

  it('serves a public GET /api/health that reports readiness and nothing else', async () => {
    const res = await http.get('/api/health')
    expect(res.status).toBe(200)
    const body = await res.json() as Record<string, unknown>
    expect(body.status).toBe('ok')
    expect(typeof body.timestamp).toBe('string')
    expect(Object.keys(body).sort()).toEqual(['status', 'timestamp'])

    const failed = await checkGuardianReadiness({
      dbProbe: () => {
        throw new Error('SQLITE_CANTOPEN: database file unavailable')
      },
    })
    expect(failed.httpStatus).toBe(503)
    expect(failed.report).toEqual({ status: 'unhealthy', timestamp: failed.report.timestamp })
  })

  it('serves the detailed report at GET /api/operator/health to viewers only', async () => {
    expect((await http.get('/api/operator/health')).status).toBe(401)
    expect((await http.get('/api/operator/health', { actingAs: plainUser })).status).toBe(403)

    const res = await http.get('/api/operator/health', { actingAs: viewerUser })
    expect(res.status).toBe(200)
    const body = await res.json() as {
      status: string
      timestamp: string
      checks: {
        database: { ok: boolean, latencyMs: number }
        feedKey: { configured: boolean, status: string }
        hosts: { total: number, stale: number, staleThresholdMinutes: number }
        wafController: { configured: boolean, status: string }
      }
    }
    expect(['ok', 'degraded']).toContain(body.status)
    expect(body.checks.database.ok).toBe(true)
    expect(body.checks.feedKey.configured).toBe(true)
    expect(body.checks.hosts.total).toBeGreaterThanOrEqual(1)
    expect(body.checks.hosts.stale).toBeGreaterThanOrEqual(0)
    expect(body.checks.wafController.status).toBe('unconfigured')

    // Simulated database outage must yield HTTP 503 + unhealthy status.
    const failed = await checkGuardianHealth({
      dbProbe: () => {
        throw new Error('SQLITE_CANTOPEN: database file unavailable')
      },
    })
    expect(failed.httpStatus).toBe(503)
    expect(failed.report.status).toBe('unhealthy')
    expect(failed.report.checks.database.ok).toBe(false)
    expect(failed.report.checks.database.error).toContain('SQLITE_CANTOPEN')
  })

  it('probes the WAF controller on the contract path and reuses the result briefly', async () => {
    const probed: string[] = []
    const healthy = (async (input: string | URL | Request) => {
      probed.push(String(input))
      return new Response(JSON.stringify({ status: 'ok' }), { status: 200, headers: { 'Content-Type': 'application/json' } })
    }) as unknown as typeof fetch

    setSetting('waf_controller_url', 'http://10.20.30.40:8443', 'test')
    try {
      const ok = await checkGuardianHealth({ fetchImpl: healthy, nowMs: 1_000_000 })
      expect(ok.report.checks.wafController.status).toBe('ok')
      expect(probed).toEqual(['http://10.20.30.40:8443/api/v1/health'])

      // Within the cache window the controller is not asked again.
      await checkGuardianHealth({ fetchImpl: healthy, nowMs: 1_010_000 })
      expect(probed.length).toBe(1)

      // A configured but unreachable controller marks health as degraded (still 200 because the DB is up).
      const degraded = await checkGuardianHealth({
        nowMs: 2_000_000,
        fetchImpl: (async () => {
          throw new Error('connection refused')
        }) as unknown as typeof fetch,
      })
      expect(degraded.httpStatus).toBe(200)
      expect(degraded.report.status).toBe('degraded')
      expect(degraded.report.checks.wafController.status).toBe('unreachable')
    }
    finally {
      setSetting('waf_controller_url', '', 'test')
    }
  })

  it('exposes Prometheus 0.0.4 gauges at GET /api/operator/metrics', async () => {
    const res = await http.get('/api/operator/metrics', { actingAs: viewerUser })
    expect(res.status).toBe(200)
    expect(res.headers.get('content-type')).toContain('text/plain')
    const text = await res.text()
    expect(text).toContain('# TYPE guardian_fleet_score gauge')
    expect(text).toContain('guardian_hosts_total{state="healthy"}')
    expect(text).toMatch(/guardian_detections_total\{severity="high",source="clamav"\} [1-9]\d*/)
    expect(text).toMatch(/guardian_quarantine_held [1-9]\d*/)
    expect(text).toMatch(/guardian_cve_exposures_total\{kev="true"\} [1-9]\d*/)
    expect(text).toMatch(/guardian_cve_exposures_total\{kev="false"\} [1-9]\d*/)
    expect(text).toMatch(/guardian_waf_events_total\{action="blocked"\} [1-9]\d*/)
    expect(text).toMatch(/guardian_waf_events_total\{action="logged"\} [1-9]\d*/)
    expect(text).toContain('guardian_feed_age_seconds{kind="clamav",name="ClamAV Main"}')

    // Every count is the number of rows it labels.
    const count = (table: 'detections' | 'cve_exposures' | 'waf_events', column: string, value: unknown) =>
      Number(db.selectFrom(table).where(column, '=', value).count())
    const metric = (name: string) => Number(text.split('\n').find(line => line.startsWith(`${name} `))!.slice(name.length + 1))
    expect(metric('guardian_detections_total{severity="high",source="clamav"}')).toBe(Number(db.selectFrom('detections').where('severity', '=', 'high').where('source', '=', 'clamav').count()))
    expect(metric('guardian_cve_exposures_total{kev="true"}')).toBe(count('cve_exposures', 'kev', true))
    expect(metric('guardian_cve_exposures_total{kev="false"}')).toBe(count('cve_exposures', 'kev', false))
    expect(metric('guardian_waf_events_total{action="blocked"}')).toBe(count('waf_events', 'action', 'blocked'))
    expect(metric('guardian_waf_events_total{action="logged"}')).toBe(count('waf_events', 'action', 'logged'))

    // Direct helper matches HTTP output structure.
    expect(renderPrometheusMetrics()).toContain('guardian_fleet_score ')
  })

  it('enforces anonymous 401, plain-user 403, read-only viewer/auditor 200/403, and operator full access', async () => {
    const readRoutes = [
      '/api/operator/me',
      '/api/operator/metrics',
      '/api/operator/overview',
      '/api/operator/detections',
      '/api/operator/quarantine',
      '/api/operator/hosts',
      `/api/operator/hosts/${hostId}`,
      '/api/operator/cves',
      '/api/operator/waf/overview',
      '/api/operator/incidents',
      '/api/operator/feeds',
      '/api/operator/policies',
      '/api/operator/settings',
      '/api/operator/audit-logs',
    ]

    // Anonymous callers receive 401 across read and write endpoints.
    for (const path of ['/api/operator/overview', '/api/operator/metrics', '/api/operator/settings']) {
      const res = await http.get(path)
      expect(res.status).toBe(401)
    }
    const anonWrite = await http.post('/api/operator/policies', { body: { name: 'anon' } })
    expect(anonWrite.status).toBe(401)

    // Signed-in user with no Guardian role gets 403 on read and write.
    expect((await http.get('/api/operator/overview', { actingAs: plainUser })).status).toBe(403)
    expect((await http.patch('/api/operator/settings', { actingAs: plainUser, body: { staleHostMinutes: 45 } })).status).toBe(403)

    // Both viewer and auditor can read every read-only dashboard API (200)...
    for (const roUser of [viewerUser, auditorUser]) {
      for (const path of readRoutes) {
        const res = await http.get(path, { actingAs: roUser })
        expect(res.status).toBe(200)
      }
      const me = await (await http.get('/api/operator/me', { actingAs: roUser })).json() as { canMutate: boolean, isViewer: boolean }
      expect(me.isViewer).toBe(true)
      expect(me.canMutate).toBe(false)

      // ...and are refused (403) on enrolment token inventory and on changes. route-authorization.test.ts
      // checks every route that changes something; these are the ones the dashboard uses most.
      expect((await http.get('/api/operator/hosts/enrolment-tokens', { actingAs: roUser })).status).toBe(403)
      expect((await http.post('/api/operator/quarantine/restore', { actingAs: roUser, body: { ids: [1], confirmed: true, expectedCount: 1 } })).status).toBe(403)
      expect((await http.post('/api/operator/quarantine/delete', { actingAs: roUser, body: { ids: [1], confirmed: true, expectedCount: 1 } })).status).toBe(403)
      expect((await http.post('/api/operator/policies', { actingAs: roUser, body: { name: 'blocked' } })).status).toBe(403)
      expect((await http.patch('/api/operator/settings', { actingAs: roUser, body: { staleHostMinutes: 45 } })).status).toBe(403)
      expect((await http.post('/api/operator/feeds/malwarebazaar', { actingAs: roUser, body: { enabled: false } })).status).toBe(403)
      expect((await http.post('/api/operator/waf/sites/api.example/graduate', { actingAs: roUser, body: { reason: 'nope' } })).status).toBe(403)
      expect((await http.delete(`/api/operator/hosts/${hostId}`, { actingAs: roUser })).status).toBe(403)
    }

    // Operator retains full read + write access.
    const opMe = await (await http.get('/api/operator/me', { actingAs: operatorUser })).json() as { role: string, canMutate: boolean }
    expect(opMe.role).toBe('operator')
    expect(opMe.canMutate).toBe(true)
    expect((await http.get('/api/operator/hosts/enrolment-tokens', { actingAs: operatorUser })).status).toBe(200)
    expect((await http.patch('/api/operator/settings', { actingAs: operatorUser, body: { staleHostMinutes: 25 } })).status).toBe(200)
  })
})
