import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { upsertAlertChannel } from '../../app/Guardian/alerts'
import { createEnrolmentToken, enrolHost, ingestWafEvents } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'
import { eventBindings, renderView } from '../support/render'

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
    const handlers = eventBindings(html).join('\n')
    expect(handlers).toContain('prefillWizard(0, 0)')
    expect(handlers).toContain('graduateSite(0)')
    expect(handlers).not.toContain('alert(document.domain)')
    expect(handlers).not.toContain('shop')
    // The values still reach the client, inside the escaped script payload.
    expect(html).toContain(JSON.stringify(HOSTILE_PATH).replace(/</g, '\\u003c'))
  }, 60_000)

  it('keeps caller-chosen alert channel ids out of handler attributes', async () => {
    const html = await renderView('dashboard/settings')
    const handlers = eventBindings(html).join('\n')
    expect(handlers).toContain('testAlertChannel(0)')
    expect(handlers).not.toContain('alert(1)')
    expect(html).toContain(JSON.stringify(HOSTILE_CHANNEL_ID))
  }, 60_000)
})
