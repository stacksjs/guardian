import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestScans } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('the quarantine page', () => {
  let html = ''
  let held: number[] = []

  beforeAll(async () => {
    await freshDatabase()
    const host = authenticateHost(enrolHost({ token: createEnrolmentToken('quarantine-page'), name: 'q-host', platform: 'linux', role: 'server' }).credential)!
    ingestScans(host, [{
      scanKey: 'quarantine-page',
      target: '/srv',
      trigger: 'manual',
      startedAt: new Date().toISOString(),
      files: 3,
      bytes: 3,
      detections: [0, 1, 2].map(i => ({ path: `/srv/q/${i}.bin`, signature: `Q.${i}`, source: 'clamav', severity: 'high', action: 'quarantined', quarantine: { storedAt: `/var/lib/guardian/quarantine/q-${i}.quar`, size: 1 } })),
    }])
    const rows = db.selectFrom('quarantine_items').select(['id']).orderBy('id', 'asc').get() as Array<{ id: number }>
    db.updateTable('quarantine_items').set({ state: 'restored' }).where('id', '=', rows[2]!.id).execute()
    held = rows.slice(0, 2).map(r => Number(r.id))
    html = await renderView('dashboard/quarantine')
  }, 60_000)

  it('counts the files in each state', () => {
    for (const label of ['All (3)', 'Held (2)', 'Restored (1)', 'Deleted (0)'])
      expect(html).toContain(`${label}</button>`)
  })

  it('ticks each held file from the selection, and offers to tick them all', () => {
    expect(html).toMatch(/(?:const|var) heldIds = \[(\d+),(\d+)\];/)
    expect((JSON.parse(html.match(/(?:const|var) heldIds = (\[[^\]]*\]);/)![1]!) as number[]).sort((a, b) => a - b)).toEqual(held)
    for (const id of held)
      expect(html).toContain(`:checked="selectedIds().includes(${id})"`)
    expect(html).toContain('aria-label="Select every held file" :checked="allHeldSelected()"')
  })
})
