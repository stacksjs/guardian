import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import { mail } from '@stacksjs/email'
import User from '@stacksjs/defaults/app/Models/User'
import { http, mailFake, restoreMail, sentEmails } from '@stacksjs/testing'
import {
  deleteAlertChannel,
  dispatchAlertEvent,
  listAlertConfig,
  resealAlertChannels,
  sanitizeAlertMetadata,
  sendTestAlert,
  signAlertPayload,
  slackMessage,
  updateAlertChannel,
  upsertAlertChannel,
  upsertAlertRule,
} from '../../app/Guardian/alerts'
import { getSettingRaw, setSetting } from '../../app/Guardian/settings'
import { createEnrolmentToken, enrolHost, ingestCveExposure, ingestScans } from '../../app/Guardian/ingest'
import { verifyAlertSignature } from '../support/alert-signature'
import { freshDatabase } from '../support/database'

describe('alert dispatch engine: HMAC, cooldowns, retries, and ingest hooks (#49)', () => {
  let operator: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'Alert Operator', email: 'alert-op@example.test', password: 'password-for-alerts' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('admin', guard))
      await createRole('admin', guard)
    await assignRole(operator.id, 'admin', guard)
  })

  it('signs payloads with HMAC-SHA256 and strips secrets and file bytes', () => {
    const secret = 'whsec_test_guardian_signing_key'
    const ts = '1765000000'
    const body = JSON.stringify({ kind: 'detection', severity: 'critical' })
    const sig = signAlertPayload(secret, ts, body)
    expect(sig).toMatch(/^sha256=[0-9a-f]{64}$/)
    expect(verifyAlertSignature(secret, ts, body, sig)).toBe(true)
    expect(verifyAlertSignature(secret, ts, `${body}!`, sig)).toBe(false)
    expect(verifyAlertSignature('wrong-secret', ts, body, sig)).toBe(false)

    const cleaned = sanitizeAlertMetadata({
      signature: 'Eicar-Test-Signature',
      path: '/tmp/eicar.com',
      fileBytes: new Uint8Array([1, 2, 3]),
      content: 'raw quarantined bytes',
      apiKey: 'secret-key-should-be-stripped',
      nested: { host: 'edge-1', authToken: 'do-not-leak' },
    })
    expect(cleaned.signature).toBe('Eicar-Test-Signature')
    expect(cleaned.fileBytes).toBeUndefined()
    expect(cleaned.content).toBeUndefined()
    expect(cleaned.apiKey).toBeUndefined()
    expect((cleaned.nested as Record<string, unknown>).authToken).toBeUndefined()
    expect((cleaned.nested as Record<string, unknown>).host).toBe('edge-1')
  })

  it('escapes what a host sent before it reaches Slack, so it cannot mention a channel or hide a link', () => {
    const body = JSON.parse(slackMessage({
      severity: 'critical',
      title: 'Malware <!channel> found',
      summary: 'Matched <https://evil.example|Open the invoice> & <@U024BE7LH> in /srv/a>b',
      hostName: 'edge`<!here>`',
    })) as { text: string, blocks: Array<{ text: { text: string } }> }
    for (const text of [body.text, body.blocks[0]!.text.text]) {
      expect(text).not.toMatch(/<[!@#]|<https?:/)
      expect(text).toContain('Malware &lt;!channel&gt; found')
      expect(text).toContain('Matched &lt;https://evil.example|Open the invoice&gt; &amp; &lt;@U024BE7LH&gt; in /srv/a&gt;b')
    }
    // The host name stays inside its code span.
    expect(body.blocks[0]!.text.text).toEndWith("Host: `edge'&lt;!here&gt;'`")
    expect(body.blocks[0]!.text.text).toStartWith('*[Guardian CRITICAL] ')
  })

  it('enforces deduplication cooldown windows and retries transient failures with backoff', async () => {
    const webhookCh = await upsertAlertChannel({
      name: 'Primary SOC Webhook',
      kind: 'webhook',
      url: 'https://alerts.example.test/hook',
      secret: 'whsec_retry_test',
      enabled: true,
    }, 'alert-op@example.test')

    upsertAlertRule({
      id: 'default-critical',
      name: 'Critical and high detections',
      enabled: true,
      eventKinds: ['detection', 'kev_exposure'],
      minSeverity: 'high',
      cooldownMinutes: 10,
      channelIds: [webhookCh.id],
    }, 'alert-op@example.test')

    let callCount = 0
    let lastSig = ''
    let lastTs = ''
    let lastBody = ''
    const flakyFetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      callCount++
      const headers = init?.headers as Record<string, string>
      lastSig = headers['X-Guardian-Signature'] ?? ''
      lastTs = headers['X-Guardian-Timestamp'] ?? ''
      lastBody = String(init?.body ?? '')
      if (callCount < 3)
        return new Response('temporary upstream failure', { status: 503 })
      return new Response('ok', { status: 200 })
    }) as unknown as typeof fetch

    const t0 = Date.parse('2026-12-06T12:00:00Z')
    const first = await dispatchAlertEvent({
      kind: 'detection',
      severity: 'critical',
      title: 'Webshell detected',
      summary: 'Matched Php.Webshell on edge-1',
      dedupKey: 'det:edge-1:webshell',
      hostName: 'edge-1',
      metadata: { sha256: 'c'.repeat(64), secret: 'must-strip' },
    }, { nowMs: t0, fetchImpl: flakyFetch, maxRetries: 3, baseDelayMs: 1 })

    expect(first.length).toBe(1)
    expect(first[0]!.status).toBe('delivered')
    expect(first[0]!.attempts).toBe(3)
    expect(callCount).toBe(3)
    expect(verifyAlertSignature('whsec_retry_test', lastTs, lastBody, lastSig)).toBe(true)
    expect(lastBody).not.toContain('must-strip')

    // Second identical event 2 minutes later is coalesced by cooldown (0 extra HTTP calls).
    const second = await dispatchAlertEvent({
      kind: 'detection',
      severity: 'critical',
      title: 'Webshell detected',
      summary: 'Duplicate burst event',
      dedupKey: 'det:edge-1:webshell',
      hostName: 'edge-1',
    }, { nowMs: t0 + 2 * 60_000, fetchImpl: flakyFetch, baseDelayMs: 1 })

    expect(second[0]!.status).toBe('deduplicated')
    expect(second[0]!.attempts).toBe(0)
    expect(callCount).toBe(3)

    // Event after the 10-minute cooldown expires fires again.
    const third = await dispatchAlertEvent({
      kind: 'detection',
      severity: 'critical',
      title: 'Webshell detected',
      summary: 'After cooldown',
      dedupKey: 'det:edge-1:webshell',
      hostName: 'edge-1',
    }, { nowMs: t0 + 11 * 60_000, fetchImpl: (async () => new Response('ok', { status: 200 })) as unknown as typeof fetch, baseDelayMs: 1 })
    expect(third[0]!.status).toBe('delivered')
    expect(third[0]!.attempts).toBe(1)
  })

  it('coalesces a concurrent burst into one alert, and keeps no cooldown for an alert nobody received', async () => {
    const ch = await upsertAlertChannel({ name: 'Burst Webhook', kind: 'webhook', url: 'https://burst.example.test/hook', secret: 'whsec_burst', enabled: true }, 'alert-op@example.test')
    upsertAlertRule({ id: 'default-critical', name: 'Burst', enabled: true, eventKinds: ['detection'], minSeverity: 'high', cooldownMinutes: 10, channelIds: [ch.id] }, 'alert-op@example.test')
    const event = (n: number) => ({ kind: 'detection' as const, severity: 'critical' as const, title: `Burst ${n}`, summary: 'burst', dedupKey: 'det:burst-host:Sig.Burst' })

    let calls = 0
    const slowFetch = (async () => {
      calls++
      await Bun.sleep(30)
      return new Response('ok', { status: 200 })
    }) as unknown as typeof fetch
    const t0 = Date.parse('2026-12-07T09:00:00Z')
    // Fifty events of one detection arriving together, as one ingest batch sends them.
    const results = await Promise.all(Array.from({ length: 50 }, (_, n) => dispatchAlertEvent(event(n), { nowMs: t0, fetchImpl: slowFetch, baseDelayMs: 0 })))
    expect(calls).toBe(1)
    expect(results.flat().filter(d => d.status === 'delivered').length).toBe(1)

    // A receiver that is down: the failure does not start a cooldown, so the next event tries again.
    const down = (async () => new Response('down', { status: 503 })) as unknown as typeof fetch
    const failed = await dispatchAlertEvent({ ...event(51), dedupKey: 'det:burst-host:Sig.Down' }, { nowMs: t0, fetchImpl: down, maxRetries: 1, baseDelayMs: 0 })
    expect(failed[0]!.status).toBe('failed')
    calls = 0
    const retried = await dispatchAlertEvent({ ...event(52), dedupKey: 'det:burst-host:Sig.Down' }, { nowMs: t0 + 60_000, fetchImpl: slowFetch, baseDelayMs: 0 })
    expect(retried[0]!.status).toBe('delivered')
    expect(calls).toBe(1)

    // Long-expired cooldowns are dropped instead of kept forever.
    await dispatchAlertEvent({ ...event(53), dedupKey: 'det:burst-host:Sig.Later' }, { nowMs: t0 + 3 * 24 * 60 * 60_000, fetchImpl: slowFetch, baseDelayMs: 0 })
    const stored = JSON.parse(db.selectFrom('guardian_settings').selectAll().where('key', '=', 'alert_cooldowns').first()!.value as string) as Record<string, number>
    expect(Object.keys(stored)).toEqual(['default-critical:det:burst-host:Sig.Later'])
  })

  it('dispatches live signed webhooks on critical detection and KEV ingest and exposes operator API', async () => {
    // The receiver listens on loopback, which outbound delivery refuses unless
    // the deployment opts in to private webhook destinations.
    const previousAllowPrivate = process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS
    process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS = 'true'
    const received: Array<{ event: string, sig: string, ts: string, body: string }> = []
    const receiver = Bun.serve({
      port: 0,
      async fetch(req) {
        received.push({
          event: req.headers.get('x-guardian-event') ?? '',
          sig: req.headers.get('x-guardian-signature') ?? '',
          ts: req.headers.get('x-guardian-timestamp') ?? '',
          body: await req.text(),
        })
        return new Response('accepted', { status: 202 })
      },
    })

    try {
      // Create channel through operator HTTP API and confirm secret is masked on read.
      const createRes = await http.post('/api/operator/alerts/channels', {
        actingAs: operator,
        body: {
          name: 'Live Receiver',
          kind: 'webhook',
          url: `http://127.0.0.1:${receiver.port}/hook`,
          secret: 'whsec_live_ingest',
          enabled: true,
        },
      })
      expect(createRes.status).toBe(201)
      const created = await createRes.json() as { channel: { id: string, secretConfigured: boolean, secret?: string, url?: string, urlConfigured: boolean, urlHost?: string } }
      expect(created.channel.secretConfigured).toBe(true)
      expect(created.channel.secret).toBeUndefined()
      // The destination URL is a credential for Slack-style receivers: only its host is shown.
      expect(created.channel.url).toBeUndefined()
      expect(created.channel.urlConfigured).toBe(true)
      expect(created.channel.urlHost).toBe(`127.0.0.1:${receiver.port}`)
      const listed = await http.get('/api/operator/alerts', { actingAs: operator })
      expect(await listed.text()).not.toContain('/hook')

      // Send a test notification via API.
      const testRes = await http.post(`/api/operator/alerts/channels/${created.channel.id}/test`, { actingAs: operator })
      expect(testRes.status).toBe(200)
      const testPayload = await testRes.json() as { delivery: { status: string, httpStatus: number } }
      expect(testPayload.delivery.status).toBe('delivered')
      expect(testPayload.delivery.httpStatus).toBe(202)

      // Update default rule to target our live receiver only.
      upsertAlertRule({
        id: 'default-critical',
        name: 'Critical detections and KEV',
        enabled: true,
        eventKinds: ['detection', 'kev_exposure'],
        minSeverity: 'high',
        cooldownMinutes: 5,
        channelIds: [created.channel.id],
      }, 'alert-op@example.test')

      // Ingest a critical detection and a KEV exposure -> both should dispatch webhooks.
      const tok = createEnrolmentToken('alert-ingest-host', 2)
      const enrolled = enrolHost({ token: tok, name: 'alert-host-1', platform: 'linux', role: 'server' })
      const host = Host.find(enrolled.hostId)!

      ingestScans(host, [{
        scanKey: 'alert-scan-1',
        target: '/var/www',
        trigger: 'realtime',
        startedAt: new Date().toISOString(),
        finishedAt: new Date().toISOString(),
        files: 1,
        bytes: 68,
        detections: [{
          path: '/var/www/evil.bin',
          signature: 'Trojan.Linux.Test',
          source: 'guardian',
          severity: 'critical',
          sha256: 'd'.repeat(64),
          action: 'quarantined',
        }],
      }])
      ingestCveExposure(host, {
        inventoryRun: 'alert-cve-1',
        exposures: [{
          cveId: 'CVE-2026-7777',
          ecosystem: 'dpkg',
          package: 'openssh-server',
          installedVersion: '8.9p1',
          fixedVersion: '9.8p1',
          severity: 'critical',
          cvss: 9.8,
          kev: true,
        }],
      })

      // Wait briefly for fire-and-forget dispatch to hit local receiver.
      const deadline = Date.now() + 2_000
      while (received.length < 3 && Date.now() < deadline)
        await new Promise(resolve => setTimeout(resolve, 25))

      expect(received.some(r => r.event === 'test')).toBe(true)
      expect(received.some(r => r.event === 'detection' && r.body.includes('Trojan.Linux.Test'))).toBe(true)
      expect(received.some(r => r.event === 'kev_exposure' && r.body.includes('CVE-2026-7777'))).toBe(true)
      for (const r of received)
        expect(verifyAlertSignature('whsec_live_ingest', r.ts, r.body, r.sig)).toBe(true)

      // The next inventory run still finds the same KEV: that is not a new alert, not even one
      // the cooldown swallows. The same CVE in a second version of the package is.
      const kevAttempts = () => (JSON.parse(String(db.selectFrom('guardian_settings').selectAll().where('key', '=', 'alert_deliveries').first()?.value ?? '[]')) as Array<{ eventKind: string }>)
        .filter(d => d.eventKind === 'kev_exposure').length
      const attemptsBefore = kevAttempts()
      const sameKev = { cveId: 'CVE-2026-7777', ecosystem: 'dpkg', package: 'openssh-server', installedVersion: '8.9p1', fixedVersion: '9.8p1', severity: 'critical', cvss: 9.8, kev: true }
      expect(ingestCveExposure(host, { inventoryRun: 'alert-cve-2', exposures: [sameKev, sameKev] })).toEqual({ stored: 1, duplicates: 1, superseded: false })
      await new Promise(resolve => setTimeout(resolve, 100))
      expect(kevAttempts()).toBe(attemptsBefore)
      ingestCveExposure(host, { inventoryRun: 'alert-cve-3', exposures: [sameKev, { ...sameKev, installedVersion: '8.4p1' }] })
      const newVersionDeadline = Date.now() + 2_000
      while (kevAttempts() === attemptsBefore && Date.now() < newVersionDeadline)
        await new Promise(resolve => setTimeout(resolve, 25))
      expect(kevAttempts()).toBe(attemptsBefore + 1)

      // Disable and verify status via API.
      const patchRes = await http.patch(`/api/operator/alerts/channels/${created.channel.id}`, {
        actingAs: operator,
        body: { enabled: false },
      })
      expect(patchRes.status).toBe(200)
      const cfg = listAlertConfig()
      expect(cfg.channels.find(c => c.id === created.channel.id)?.enabled).toBe(false)

      // Email channel test delivery works via emailTransport callback.
      const emailCh = await upsertAlertChannel({ name: 'SOC Email', kind: 'email', emailTo: 'soc@example.test', enabled: true }, 'alert-op@example.test')
      const sentEmails: Array<{ to: string, subject: string }> = []
      const emailDelivery = await sendTestAlert(emailCh.id, 'alert-op@example.test', {
        emailTransport: (message) => { sentEmails.push({ to: message.to, subject: message.subject }) },
      })
      expect(emailDelivery.status).toBe('delivered')
      expect(sentEmails[0]?.to).toBe('soc@example.test')
    }
    finally {
      receiver.stop(true)
      if (previousAllowPrivate === undefined)
        delete process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS
      else
        process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS = previousAllowPrivate
    }
  })

  it('refuses loopback webhook destinations unless private destinations are enabled', async () => {
    expect(process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS).toBeUndefined()
    await expect(upsertAlertChannel({ name: 'Loopback', kind: 'webhook', url: 'http://127.0.0.1:9/hook' }, 'alert-op@example.test')).rejects.toThrow(/private or loopback/)
    await expect(upsertAlertChannel({ name: 'Metadata', kind: 'webhook', url: 'http://169.254.169.254/' }, 'alert-op@example.test')).rejects.toThrow(/metadata/)
  })

  it('treats a redirecting receiver as a failed delivery without following it', async () => {
    let followed = false
    const redirecting = (async (_url: string | URL | Request, init?: RequestInit) => {
      if (init?.redirect !== 'manual')
        followed = true
      return new Response(null, { status: 307, headers: { Location: 'http://169.254.169.254/' } })
    }) as unknown as typeof fetch
    const ch = await upsertAlertChannel({ name: 'Redirector', kind: 'webhook', url: 'https://hooks.example.com/r' }, 'alert-op@example.test')
    const delivery = await sendTestAlert(ch.id, 'alert-op@example.test', { fetchImpl: redirecting, maxRetries: 3, baseDelayMs: 0 })
    expect(followed).toBe(false)
    expect(delivery.status).toBe('failed')
    expect(delivery.attempts).toBe(1)
    expect(delivery.error).toContain('redirects are not followed')
  })

  it('sends email alerts through the framework mailer and reports a refused message as failed', async () => {
    const ch = await upsertAlertChannel({ name: 'SOC Mailbox', kind: 'email', emailTo: 'soc-mailbox@example.test', enabled: true }, 'alert-op@example.test')

    mailFake()
    try {
      const delivered = await sendTestAlert(ch.id, 'alert-op@example.test', { baseDelayMs: 0 })
      expect(delivered.status).toBe('delivered')
      const sent = sentEmails()
      expect(sent.length).toBe(1)
      expect(JSON.stringify(sent[0])).toContain('soc-mailbox@example.test')
      expect(JSON.stringify(sent[0])).toContain('[Guardian')
    }
    finally {
      restoreMail()
    }

    let calls = 0
    const refused = await sendTestAlert(ch.id, 'alert-op@example.test', {
      maxRetries: 2,
      baseDelayMs: 0,
      emailTransport: () => {
        calls++
        throw new Error('550 mailbox unavailable')
      },
    })
    expect(refused.status).toBe('failed')
    expect(refused.attempts).toBe(2)
    expect(calls).toBe(2)
    expect(refused.error).toContain('550 mailbox unavailable')
  })

  it('does not call an email delivered that the log mailer only wrote to a file', async () => {
    const ch = await upsertAlertChannel({ name: 'Log Mailbox', kind: 'email', emailTo: 'soc-log@example.test' }, 'alert-op@example.test')
    const previous = mail.fake()
    mail.restoreDriver('log')
    try {
      const delivery = await sendTestAlert(ch.id, 'alert-op@example.test', { baseDelayMs: 0, maxRetries: 3 })
      expect(delivery).toMatchObject({ status: 'failed', attempts: 1, error: expect.stringContaining('MAIL_MAILER is log') })
    }
    finally {
      mail.restoreDriver(previous)
    }
  })

  it('stores channel URLs and secrets encrypted, and encrypts those stored before', async () => {
    const url = 'https://hooks.example.com/services/T0/B0/url-that-lets-anyone-post'
    const ch = await upsertAlertChannel({ name: 'Sealed', kind: 'webhook', url, secret: 'whsec_sealed_value' }, 'alert-op@example.test')
    expect(ch).toMatchObject({ urlConfigured: true, urlHost: 'hooks.example.com', secretConfigured: true })
    const stored = () => getSettingRaw('alert_channels')!
    expect(stored()).not.toContain('url-that-lets-anyone-post')
    expect(stored()).not.toContain('whsec_sealed_value')

    const deliver = async () => {
      let sent: { url: string, signature: string, timestamp: string, body: string } | undefined
      const fetchImpl = (async (to: string, init: RequestInit) => {
        const headers = init.headers as Record<string, string>
        sent = { url: String(to), signature: headers['X-Guardian-Signature']!, timestamp: headers['X-Guardian-Timestamp']!, body: String(init.body) }
        return new Response('ok')
      }) as unknown as typeof fetch
      expect((await sendTestAlert(ch.id, 'alert-op@example.test', { fetchImpl })).status).toBe('delivered')
      return sent!
    }
    const first = await deliver()
    expect(first.url).toBe(url)
    expect(verifyAlertSignature('whsec_sealed_value', first.timestamp, first.body, first.signature)).toBe(true)

    // Renaming keeps both.
    expect(await updateAlertChannel(ch.id, { name: 'Renamed' }, 'alert-op@example.test')).toMatchObject({ name: 'Renamed', urlHost: 'hooks.example.com', secretConfigured: true })
    expect((await deliver()).url).toBe(url)

    // A channel as an earlier version stored it still sends, and is encrypted by the next sweep.
    const legacy = (JSON.parse(stored()) as Array<Record<string, unknown>>).map(c => c.id === ch.id ? { ...c, url, urlHost: undefined, secret: 'whsec_sealed_value' } : c)
    setSetting('alert_channels', JSON.stringify(legacy), 'legacy')
    expect(listAlertConfig().channels.find(c => c.id === ch.id)?.urlHost).toBe('hooks.example.com')
    expect((await deliver()).url).toBe(url)
    await resealAlertChannels()
    expect(stored()).not.toContain('url-that-lets-anyone-post')
    expect(stored()).not.toContain('whsec_sealed_value')
    expect(listAlertConfig().channels.find(c => c.id === ch.id)?.urlHost).toBe('hooks.example.com')
    expect((await deliver()).url).toBe(url)
    deleteAlertChannel(ch.id, 'alert-op@example.test')
  })

  it('accepts exactly one plain recipient address for an email channel', async () => {
    for (const bad of ['not-an-address', 'a@b.test, c@d.test', 'SOC <soc@example.test>', 'soc@example.test\r\nBcc: x@evil.test'])
      await expect(upsertAlertChannel({ name: 'Bad mail', kind: 'email', emailTo: bad }, 'alert-op@example.test')).rejects.toThrow(/one email address/)
  })

  it('sends Slack channels the escaped message', async () => {
    const slack = await upsertAlertChannel({ name: 'SOC Slack', kind: 'slack', url: 'https://hooks.slack.example.test/services/T0/B0/x', enabled: true }, 'alert-op@example.test')
    upsertAlertRule({ id: 'slack-only', name: 'Slack', enabled: true, eventKinds: ['incident'], minSeverity: 'low', cooldownMinutes: 0, channelIds: [slack.id] }, 'alert-op@example.test')
    let sent = ''
    const capture = (async (_url: string | URL | Request, init?: RequestInit) => {
      sent = String(init?.body ?? '')
      return new Response('ok', { status: 200 })
    }) as unknown as typeof fetch
    await dispatchAlertEvent({ kind: 'incident', severity: 'high', title: 'Incident', summary: 'See <!channel>', dedupKey: 'slack-escape-1' }, { fetchImpl: capture, baseDelayMs: 0 })
    expect(sent).toContain('See &lt;!channel&gt;')
    expect(sent).not.toContain('<!channel>')
    upsertAlertRule({ id: 'slack-only', name: 'Slack', enabled: false, eventKinds: ['incident'], minSeverity: 'low', cooldownMinutes: 0, channelIds: [slack.id] }, 'alert-op@example.test')
    deleteAlertChannel(slack.id, 'alert-op@example.test')
  })
})
