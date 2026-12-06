import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { sweepSecurityAlerts } from '../../app/Guardian/alert-sweeper'
import { upsertAlertChannel, upsertAlertRule } from '../../app/Guardian/alerts'
import { createEnrolmentToken, enrolHost, ingestFindings, ingestScans, ingestWafEvents } from '../../app/Guardian/ingest'
import SweepSecurityAlerts from '../../app/Jobs/SweepSecurityAlerts'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('scheduled stale-host and correlated incident alert sweeper (#59)', () => {
  let operator: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'Sweep Operator', email: 'sweep-op@example.test', password: 'password-for-sweep' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('admin', guard))
      await createRole('admin', guard)
    await assignRole(operator.id, 'admin', guard)
  })

  it('alerts on stale hosts and correlated incidents once per cooldown window and exposes POST /api/operator/alerts/sweep', async () => {
    const nowMs = Date.parse('2026-12-06T15:00:00Z')
    const staleIso = new Date(nowMs - 90 * 60_000).toISOString()
    const recentIso = new Date(nowMs - 2 * 60_000).toISOString()

    // Create one stale host and one active host with a correlated multi-engine incident
    const staleTok = createEnrolmentToken('stale-sweep-host', 2)
    const staleEnrolled = enrolHost({ token: staleTok, name: 'stale-sweep-box', platform: 'linux', role: 'server' })
    db.updateTable('hosts').set({ last_seen_at: staleIso }).where('id', '=', staleEnrolled.hostId).execute()

    const incTok = createEnrolmentToken('inc-sweep-host', 2)
    const incEnrolled = enrolHost({ token: incTok, name: 'inc-sweep-box', platform: 'linux', role: 'server' })
    const incHost = Host.find(incEnrolled.hostId)!

    ingestScans(incHost, [{
      scanKey: 'sweep-scan-1',
      target: '/var/www/uploads',
      trigger: 'upload',
      startedAt: recentIso,
      finishedAt: recentIso,
      files: 1,
      bytes: 128,
      detections: [{
        path: '/var/www/uploads/dropper.php',
        signature: 'Php.Webshell.Sweeper',
        source: 'guardian',
        severity: 'critical',
        sha256: 'e'.repeat(64),
        action: 'quarantined',
      }],
    }])
    ingestFindings(incHost, [{
      findingKey: 'persistence.sweeper:/etc/cron.d/evil',
      check: 'persistence.cron',
      category: 'persistence',
      severity: 'critical',
      title: 'Unauthorized cron entry on inc-sweep-box',
      seenAt: recentIso,
    }])
    ingestWafEvents(incHost, [{
      eventId: 'sweep-waf-1',
      occurredAt: recentIso,
      site: 'shop.example',
      ruleId: 933100,
      anomalyScore: 15,
      action: 'blocked',
      clientIp: '203.0.113.99',
      method: 'POST',
      path: '/upload',
      messages: ['PHP upload'],
    }])

    const ch = upsertAlertChannel({
      name: 'Sweeper Webhook',
      kind: 'webhook',
      url: 'https://sweeper.example.test/alerts',
      secret: 'whsec_sweeper',
      enabled: true,
    }, 'sweep-op@example.test')

    upsertAlertRule({
      id: 'default-critical',
      name: 'Stale hosts and correlated incidents',
      enabled: true,
      eventKinds: ['stale_host', 'incident'],
      minSeverity: 'high',
      cooldownMinutes: 30,
      channelIds: [ch.id],
    }, 'sweep-op@example.test')

    const sentEvents: string[] = []
    const stubFetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>
      sentEvents.push(headers['X-Guardian-Event'] ?? '')
      return new Response('ok', { status: 200 })
    }) as unknown as typeof fetch

    const first = await sweepSecurityAlerts({ nowMs, fetchImpl: stubFetch, baseDelayMs: 0 })
    expect(first.staleHostsFound).toBeGreaterThanOrEqual(1)
    expect(first.incidentsEvaluated).toBeGreaterThanOrEqual(1)
    expect(sentEvents).toContain('stale_host')
    expect(sentEvents).toContain('incident')
    const countAfterFirst = sentEvents.length

    // Second sweep 5 minutes later must deduplicate all already-alerted stale hosts and incidents
    const second = await sweepSecurityAlerts({ nowMs: nowMs + 5 * 60_000, fetchImpl: stubFetch, baseDelayMs: 0 })
    expect(sentEvents.length).toBe(countAfterFirst)
    expect(second.deliveries.every(d => d.status === 'deduplicated')).toBe(true)

    // Disable channel before testing HTTP endpoint & Job so they don't make external network calls
    upsertAlertChannel({ id: ch.id, name: ch.name, kind: 'webhook', url: ch.url, enabled: false }, 'sweep-op@example.test')

    const jobResult = await SweepSecurityAlerts.handle!({} as any)
    expect(jobResult).toBeDefined()

    const apiRes = await http.post('/api/operator/alerts/sweep', { actingAs: operator })
    expect(apiRes.status).toBe(200)
    const apiBody = await apiRes.json() as { checkedAt: string, staleHostsFound: number }
    expect(typeof apiBody.checkedAt).toBe('string')
  })
})
