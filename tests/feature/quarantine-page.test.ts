import { beforeAll, describe, expect, it } from 'bun:test'
import { enterRequestScope, installRequestScope } from '@stacksjs/config'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestScans } from '../../app/Guardian/ingest'
import { quarantinePage } from '../../app/Guardian/operator/quarantine'
import { freshDatabase } from '../support/database'
import { clientValue, renderView } from '../support/render'

describe('the quarantine page', () => {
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
      expect(html).toContain(`${label}</a>`)
  })

  it('ticks each held file from the selection, and offers to tick them all', () => {
    expect((clientValue(html, 'heldIds') as number[]).toSorted((a, b) => a - b)).toEqual(held)
    for (const id of held)
      expect(html).toContain(`:checked="selectedIds().includes(${id})"`)
    expect(html).toContain('aria-label="Select every held file on this page" :checked="allHeldSelected()"')
  })

  it('shows one state and one page of files at a time, from its address', async () => {
    const at = async (query: string) => {
      installRequestScope()
      enterRequestScope(new Request(`http://guardian.test/dashboard/quarantine${query}`))
      return renderView('dashboard/quarantine')
    }
    const restored = await at('?state=restored')
    expect(restored).toContain('/srv/q/2.bin')
    expect(restored).not.toContain('/srv/q/0.bin')
    const older = await at(`?before=${held[1]}`)
    expect(older).toContain('/srv/q/0.bin')
    expect(older).not.toContain('/srv/q/1.bin')
    expect(older).toContain('>Newest files</a>')
    expect(await at(`?before=${held[0]}`)).toContain('No quarantined file matches this view.')
    // The page after a full one, and none after the last.
    const first = quarantinePage({}, { limit: 2 })
    expect(first.items.length).toBe(2)
    expect(quarantinePage({}, { limit: 2, before: first.nextBefore! })).toMatchObject({ items: [{ id: held[0] }], nextBefore: null })
  }, 60_000)
})
