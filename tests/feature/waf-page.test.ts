import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import { setSetting } from '../../app/Guardian/settings'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

async function renderAt(url: string): Promise<string> {
  installRequestScope()
  enterRequestScope(new Request(`http://guardian.test${url}`))
  return renderView(new URL(url, 'http://guardian.test').pathname.replace(/^\//, ''))
}

describe.skipIf(onPostgres)('the WAF page and the zig-waf controller', () => {
  let server: ReturnType<typeof Bun.serve>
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
    server.stop(true)
  })

  it('renders without asking the controller, and asks it when the fleet tab is opened', async () => {
    const page = await renderAt('/dashboard/waf?site=shop.example')
    expect(controllerRequests).toBe(0)
    expect(page).toContain('href="/dashboard/waf?tab=fleet&amp;site=shop.example"')

    const fleetPage = await renderAt('/dashboard/waf?tab=fleet')
    expect(controllerRequests).toBe(1)
    expect(fleetPage).toContain('page-edge')
  }, 60_000)
})
