import { beforeAll, describe, expect, it } from 'bun:test'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import { createEnrolmentToken, enrolHost } from '../../app/Guardian/ingest'
import { SEVERITIES } from '../../app/Guardian/severity'
import { severityBadgeClass } from '../../resources/functions/severity'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

describe('severity badges', () => {
  it('draw each step of the severity scale differently, and anything else neutral', () => {
    const classes = SEVERITIES.map(severityBadgeClass)
    expect(new Set(classes).size).toBe(SEVERITIES.length)
    expect(classes).not.toContain('gd-badge-neutral')
    expect(severityBadgeClass('HIGH')).toBe('gd-badge-high')
    for (const other of ['', 'severe', null, undefined, 3])
      expect(severityBadgeClass(other)).toBe('gd-badge-neutral')
  })

  it('give every class a style in the dashboard layout', async () => {
    const layout = await Bun.file(new URL('../../resources/views/layouts/dashboard.stx', import.meta.url)).text()
    for (const severity of SEVERITIES)
      expect(layout).toMatch(new RegExp(`\\.${severityBadgeClass(severity)} \\{`))
  })
})

describe.skipIf(onPostgres)('a detection opened by link', () => {
  beforeAll(async () => {
    await freshDatabase()
  }, 60_000)

  it('is drawn with its own severity, not every one as a warning', async () => {
    const hostId = enrolHost({ token: createEnrolmentToken('badges'), name: 'badges-host', platform: 'linux', role: 'server' }).hostId
    const ids: Record<string, number> = {}
    for (const severity of ['low', 'critical'] as const) {
      const scanKey = `badges-${severity}`
      db.insertInto('scans').values({ host_id: hostId, scan_key: scanKey, target: '/srv', trigger: 'manual', started_at: new Date().toISOString(), files: 1, bytes: 1, infected: 1, errors: 0, uuid: crypto.randomUUID(), created_at: new Date().toISOString() }).execute()
      const scanId = Number((db.selectFrom('scans').select(['id']).where('scan_key', '=', scanKey).first() as { id: number }).id)
      db.insertInto('detections').values({ scan_id: scanId, path: `/srv/${severity}`, signature: `Sig.${severity}`, source: 'clamav', severity, action: 'reported', sha256: null, uuid: crypto.randomUUID(), created_at: new Date().toISOString() }).execute()
      ids[severity] = Number((db.selectFrom('detections').select(['id']).where('signature', '=', `Sig.${severity}`).first() as { id: number }).id)
    }
    for (const [severity, id] of Object.entries(ids)) {
      installRequestScope()
      enterRequestScope(new Request(`http://guardian.test/dashboard/detections?id=${id}`))
      const html = await renderView('dashboard/detections')
      expect(html).toContain(`<span class="gd-badge ${severityBadgeClass(severity)}">${severity}</span>`)
    }
  }, 60_000)
})
