import { describe, expect, it } from 'bun:test'
import { renderView } from '../support/render'

describe('the tray popover before the agent has answered', () => {
  it('says it is checking each reading, rather than showing a guess', async () => {
    const html = await renderView('app/tray')
    const stats = Object.fromEntries([...html.matchAll(/data-stat="([\w-]+)"[^>]*>([^<]*)</g)].map(m => [m[1]!, m[2]!]))
    expect(stats).toMatchObject({ 'realtime': 'Checking...', 'fda': 'Checking...', 'sig-age': 'Checking...', 'threats': 'Checking...', 'last-scan': 'Checking...' })
    for (const label of ['realtimeLabel()', 'fullDiskAccessLabel()', 'threatsLabel()', 'lastScanLabel()', 'signatureAgeLabel()'])
      expect(html).toContain(`x-text="${label}"`)
  })
})
