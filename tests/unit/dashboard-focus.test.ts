import { describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { oneLineTags } from '../support/render'

const views = path.resolve(import.meta.dir, '../../resources/views/dashboard')
const source = (page: string): string => oneLineTags(readFileSync(path.join(views, page), 'utf8'))

// A panel that opens below a long list is out of sight: focus has to go to it, and come back.
describe('panels that open further down the page', () => {
  it('link a host to its detail panel, which can take focus and is named by its heading', () => {
    const hosts = source('hosts.stx')
    expect(hosts.match(/href="\/dashboard\/hosts\?host=\{\{ host\.id \}\}(#[\w-]*)?"/g)).toEqual([
      'href="/dashboard/hosts?host={{ host.id }}#host-detail"',
      'href="/dashboard/hosts?host={{ host.id }}#host-detail"',
    ])
    expect(hosts).toContain('<section id="host-detail" tabindex="-1" aria-labelledby="host-detail-title"')
    expect(source('detections.stx')).toContain('href="/dashboard/hosts?host={{ det.hostId }}#host-detail"')
  })

  it('move focus into the detection detail and back to the detection that opened it', () => {
    const detections = source('detections.stx')
    expect(detections).toContain('<h2 id="detection-detail-title" tabindex="-1"')
    expect(detections).toContain('useFocus(\'#detection-detail-title\')')
    expect(detections).toContain('@keydown.escape="closeDetail()"')
    expect(detections.match(/@click="openDetail\([^"]*\)"/g)?.every(h => h.includes('$event'))).toBe(true)
    // currentTarget is gone once the click is handled, so it is read before the detail is fetched.
    const openDetail = detections.slice(detections.indexOf('async function openDetail'))
    expect(openDetail.indexOf('event.currentTarget')).toBeLessThan(openDetail.indexOf('await '))
  })

  it('give the quarantine confirmation a name, focus at its reason, and Escape to cancel', () => {
    const quarantine = source('quarantine.stx')
    expect(quarantine).toContain('role="dialog" aria-labelledby="q-confirm-title" aria-describedby="q-confirm-detail" @keydown.escape="cancelAction()"')
    expect(quarantine).toContain('useFocus(\'#q-reason\')')
    expect(quarantine.match(/@click="beginAction\([^"]*\)"/g)?.length).toBe(4)
    expect(quarantine.match(/@click="beginAction\([^"]*\)"/g)?.every(h => h.includes('$event'))).toBe(true)
  })
})
