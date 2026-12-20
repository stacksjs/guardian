import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestFindings } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('dashboard pages render their lists on the server', () => {
  beforeAll(async () => {
    await freshDatabase()
    const host = authenticateHost(enrolHost({ token: createEnrolmentToken('render'), name: 'render-host', platform: 'linux', role: 'server' }).credential)!
    ingestFindings(host, [{ findingKey: 'ssh.root_login', check: 'ssh.root_login', category: 'hardening', severity: 'high', title: 'SSH allows root login' }])
  }, 60_000)

  it('shows each host\'s findings and score deductions', async () => {
    const html = await renderView('dashboard/hosts')
    expect(html).toContain('SSH allows root login')
    expect(html).toContain('Score deductions')
    expect(html).toContain('>hardening<')
  }, 60_000)

  it('leaves no server loop to the browser', async () => {
    // stx writes a server loop it could not resolve as an `@for` for the browser, which has none of
    // the server's variables and renders nothing. (Loops meant for the browser are written `x-for`.)
    for (const page of ['index', 'hosts', 'detections', 'incidents', 'vulnerabilities', 'waf', 'policies', 'quarantine', 'feeds', 'settings']) {
      const html = await renderView(`dashboard/${page}`)
      expect({ page, clientLoops: html.match(/\s@for="[^"]*"/g) ?? [] }).toEqual({ page, clientLoops: [] })
    }
  }, 180_000)
})
