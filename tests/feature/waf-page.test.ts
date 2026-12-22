import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestWafEvents } from '../../app/Guardian/ingest'
import { setSetting } from '../../app/Guardian/settings'
import { addSiteExclusion } from '../../app/Guardian/waf-enforcement'
import { freshDatabase } from '../support/database'
import { clientValue, renderView } from '../support/render'

async function renderAt(url: string): Promise<string> {
  installRequestScope()
  enterRequestScope(new Request(`http://guardian.test${url}`))
  return renderView(new URL(url, 'http://guardian.test').pathname.replace(/^\//, ''))
}

describe('the WAF page and the zig-waf controller', () => {
  // Unset when the setup failed before starting it; that failure is the one to report.
  let server: ReturnType<typeof Bun.serve> | undefined
  let controllerRequests = 0

  beforeAll(async () => {
    await freshDatabase()
    server = Bun.serve({
      port: 0,
      fetch(req) {
        controllerRequests++
        if (new URL(req.url).pathname === '/api/v1/nodes')
          return Response.json({ nodes: [{ node_id: 'page-node-1', hostname: 'page-edge', status: 'healthy', version: '0.2.0', last_seen_at: '2026-12-06T08:00:00Z' }] })
        return Response.json({ error: 'Not found' }, { status: 404 })
      },
    })
    setSetting('waf_controller_url', `http://127.0.0.1:${server.port}`, 'test')
  }, 60_000)

  afterAll(() => {
    setSetting('waf_controller_url', '', 'test')
    server?.stop(true)
  })

  it('renders without asking the controller, and asks it when the fleet tab is opened', async () => {
    const page = await renderAt('/dashboard/waf?site=shop.example')
    expect(controllerRequests).toBe(0)
    expect(page).toContain('href="/dashboard/waf?tab=fleet&amp;site=shop.example"')

    const fleetPage = await renderAt('/dashboard/waf?tab=fleet')
    expect(controllerRequests).toBe(1)
    expect(fleetPage).toContain('page-edge')
  }, 60_000)

  it('shows recorded events, the config Guardian generates, and no invented console state', async () => {
    const host = authenticateHost(enrolHost({ token: createEnrolmentToken('waf-page'), name: 'waf-page-edge', platform: 'linux', role: 'server' }).credential)!
    const at = new Date().toISOString()
    ingestWafEvents(host, [
      { eventId: 'page-1', occurredAt: at, site: 'shop.example', ruleId: 942100, anomalyScore: 15, action: 'blocked', clientIp: '198.51.100.7', method: 'POST', path: '/api/search', messages: [] },
      { eventId: 'page-2', occurredAt: at, site: 'shop.example', ruleId: 941100, anomalyScore: 5, action: 'logged', clientIp: null, method: 'GET', path: '/editor', messages: [] },
    ])
    addSiteExclusion('shop.example', { ruleId: 941100, pathPattern: '^/editor$', reason: 'Rich text editor' }, 'ops@example.com')

    const page = await renderAt('/dashboard/waf')
    // Recorded events, said to be recorded: nothing here streams.
    expect(page).toContain('Recent events')
    expect(page).toContain('POST /api/search')
    expect(page).not.toMatch(/Streaming|Live security events|Reconnecting/)
    // The generated config carries the site's recorded exclusion, and claims no signature or validation.
    expect(page).toContain('Generated config for shop.example')
    expect(page).toContain('ctl:ruleRemoveById=941100')
    expect(page).not.toMatch(/Ed25519 signed|Valid SecLang|waf-seclang-source/)
    // Recording an exclusion leads here: the change to review, still there after a reload.
    const recorded = await renderAt('/dashboard/waf?tab=wizard&recorded=shop.example')
    expect(clientValue(recorded, 'openTab')).toBe('wizard')
    // The browser reads this even with no filter: an undefined value would never reach it.
    expect(clientValue(recorded, 'filteredSite')).toBeNull()
    expect(clientValue(await renderAt('/dashboard/waf?site=shop.example'), 'filteredSite')).toBe('shop.example')
    expect(recorded).toContain('Exclusion recorded for shop.example')
    expect(recorded).toContain('ruleId: 941100,')
    // A site with no exclusion, or no site at all, has no change to show.
    expect(await renderAt('/dashboard/waf?tab=wizard&recorded=unknown.example')).not.toContain('Exclusion recorded for')
    expect(page).not.toContain('Exclusion recorded for')
    // The impact preview is worked out from the recorded events, not given a fixed risk.
    expect(page).not.toMatch(/low risk|Blast radius preview/)
    expect((clientValue(page, 'exclusionSamples') as unknown[])[0]).toEqual({ site: 'shop.example', ruleId: 941100, path: '/editor', action: 'logged' })
  }, 60_000)
})

