import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { upsertAlertChannel } from '../../app/Guardian/alerts'
import { createEnrolmentToken, enrolHost, ingestWafEvents } from '../../app/Guardian/ingest'
import { exactPathPattern } from '../../app/Guardian/waf-enforcement'
import { freshDatabase } from '../support/database'
import { clientValue, eventBindings, renderView } from '../support/render'

const HOSTILE_PATH = `/x');alert(document.domain);('`
const HOSTILE_SITE = `shop'.example`
const HOSTILE_CHANNEL_ID = `ch');alert(1);('`

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('dashboard event handlers never carry attacker-controlled strings', () => {
  beforeAll(async () => {
    await freshDatabase()
    const enrolled = enrolHost({
      token: createEnrolmentToken('handler-injection'),
      name: 'handler-injection-edge',
      platform: 'linux',
      role: 'server',
      nodeId: 'handler-injection-node',
    })
    ingestWafEvents(Host.find(enrolled.hostId)!, [{
      eventId: 'handler-injection-1',
      occurredAt: new Date().toISOString(),
      site: HOSTILE_SITE,
      ruleId: 941100,
      anomalyScore: 5,
      action: 'logged',
      clientIp: '198.51.100.20',
      method: 'GET',
      path: HOSTILE_PATH,
      messages: [],
    }])
    upsertAlertChannel({ id: HOSTILE_CHANNEL_ID, name: 'On-call', kind: 'email', emailTo: 'soc@example.com' }, 'test')
  }, 60_000)

  it('keeps WAF site names and request paths out of handler attributes', async () => {
    const html = await renderView('dashboard/waf')
    const bindings = eventBindings(html)
    const handlers = bindings.join('\n')
    const siteCalls = bindings.filter(b => /^(?:prefillWizard|graduateSite|rollbackSite)\(/.test(b))
    expect(siteCalls.some(b => b.startsWith('prefillWizard('))).toBe(true)
    expect(siteCalls.some(b => /^(?:graduateSite|rollbackSite)\(/.test(b))).toBe(true)
    for (const call of siteCalls)
      expect(call).toMatch(/^\w+\(\d+(?:, \d+)?\)$/)
    expect(handlers).not.toContain('alert(document.domain)')
    expect(handlers).not.toContain('shop')
    // The wizard prefill still reaches the client, as an anchored pattern
    // in the client payload.
    expect(clientValue(html, 'wafTargets')).toContainEqual({
      site: HOSTILE_SITE,
      rules: [{ ruleId: 941100, pathPattern: exactPathPattern(HOSTILE_PATH) }],
    })
  }, 60_000)

  it('keeps caller-chosen alert channel ids out of handler attributes', async () => {
    const html = await renderView('dashboard/settings')
    const bindings = eventBindings(html)
    const handlers = bindings.join('\n')
    const channelCalls = bindings.filter(b => /^(?:testAlertChannel|toggleAlertChannel)\(/.test(b))
    expect(channelCalls.length).toBeGreaterThan(0)
    for (const call of channelCalls)
      expect(call).toMatch(/^\w+\(\d+(?:, (?:true|false))?\)$/)
    expect(handlers).not.toContain('alert(1)')
    expect(clientValue(html, 'channelIds')).toContain(HOSTILE_CHANNEL_ID)
  }, 60_000)
})
