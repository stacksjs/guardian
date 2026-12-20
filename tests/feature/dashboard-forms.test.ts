import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { createPolicyRecord } from '../../app/Guardian/operator/policies'
import { setSetting } from '../../app/Guardian/settings'
import { freshDatabase } from '../support/database'
import { eventBindings, renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

/** The value a page hands its client script under `name`. */
function payload(html: string, name: string): unknown {
  const match = html.match(new RegExp(`var ${name} = (.*);\\n`))
  expect(match).not.toBeNull()
  return JSON.parse(match![1]!)
}

/** The `<input>` with this id, as rendered. */
function input(html: string, id: string): string {
  const match = html.match(new RegExp(`<input id="${id}"[^>]*>`))
  expect(match).not.toBeNull()
  return match![0]
}

describe.skipIf(onPostgres)('dashboard forms start from what is saved', () => {
  beforeAll(async () => {
    await freshDatabase()
    setSetting('stale_host_minutes', 45, 'test')
    setSetting('correlation_window_minutes', 15, 'test')
    setSetting('waf_controller_url', 'https://waf.internal.example:9443', 'test')
    setSetting('retention_waf_events_days', 400, 'test')
    setSetting('retention_detections_days', 3650, 'test')
    setSetting('malwarebazaar_enabled', true, 'test')
    setSetting('malwarebazaar_terms_accepted', true, 'test')
  }, 60_000)

  it('seeds the settings and retention forms with the saved values', async () => {
    const html = await renderView('dashboard/settings')
    expect(payload(html, 'savedSettings')).toMatchObject({
      staleHostMinutes: 45,
      correlationWindowMinutes: 15,
      wafControllerUrl: 'https://waf.internal.example:9443',
      retention: { wafEventsDays: 400, detectionsDays: 3650 },
    })
    // The client script's bindings, however the bundler declares them, start from those values.
    expect(html).toMatch(/(?:const|var) staleHostMinutes = state\(savedSettings\.staleHostMinutes\)/)
    expect(html).toMatch(/(?:const|var) retentionWafDays = state\(savedSettings\.retention\.wafEventsDays\)/)
    // The form allows what the server accepts, and no more.
    expect(input(html, 'set-stale')).toContain('min="2" max="10080"')
    expect(input(html, 'ret-det')).toContain('max="3650"')
  }, 60_000)

  it('keeps password managers away from the secret fields', async () => {
    const settings = await renderView('dashboard/settings')
    const feeds = await renderView('dashboard/feeds')
    for (const field of [input(settings, 'set-waf-tok'), input(settings, 'al-secret'), input(feeds, 'mb-key')])
      expect(field).toContain('autocomplete="new-password"')
  }, 60_000)

  it('seeds the MalwareBazaar form with the feed as saved', async () => {
    const html = await renderView('dashboard/feeds')
    expect(payload(html, 'savedMalwareBazaar')).toEqual({ enabled: true, termsAccepted: true })
    expect(html).toMatch(/(?:const|var) mbEnabled = state\(savedMalwareBazaar\.enabled\)/)
  }, 60_000)

  it('keeps policy names out of the policy page\'s handlers', async () => {
    createPolicyRecord({ name: `p');alert(1);('`, surfaces: ['uploads'], exclusions: [], failClosed: true, schedule: null }, 'test')
    const html = await renderView('dashboard/policies')
    const calls = eventBindings(html).filter(b => /^(?:deletePolicy|unassignPolicy)\(/.test(b))
    expect(calls.length).toBeGreaterThan(0)
    for (const call of calls)
      expect(call).toMatch(/^\w+\(\d+(?:, \d+)?\)$/)
    expect(eventBindings(html).join('\n')).not.toContain('alert(1)')
  }, 60_000)
})
