import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { createPolicyRecord } from '../../app/Guardian/operator/policies'
import { SCAN_SURFACES, defaultPolicy } from '../../packages/core/src/policy'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('the policies page', () => {
  let html = ''
  let savedId = 0

  beforeAll(async () => {
    await freshDatabase()
    savedId = createPolicyRecord({ name: 'servers', surfaces: ['uploads'], exclusions: [], failClosed: true, schedule: null }, 'test').id
    html = await renderView('dashboard/policies')
  }, 60_000)

  it('offers every scan surface, starting from the default policy\'s', () => {
    for (const surface of SCAN_SURFACES)
      expect(html).toContain(`:checked="surfaces().includes('${surface}')" @change="toggleSurface('${surface}', $event.target.checked)"`)
    expect(JSON.parse(html.match(/(?:const|var) defaultSurfaces = (\[[^\]]*\]);/)![1]!)).toEqual(defaultPolicy().surfaces)
    // The policy is created with the surfaces chosen, not a fixed list.
    expect(html).toContain('surfaces: surfaces(),')
  })

  it('simulates the draft or a saved policy, and shows sizes and finding keys', () => {
    expect(html).toContain('<option value="">The draft in the form above</option>')
    expect(html).toContain(`<option value="${savedId}">servers</option>`)
    expect(html).toContain('id="sim-size"')
    expect(html).toContain('x-for="row in (simResult()?.findingResults || [])"')
    expect(html).toContain('pathDecision(row, simResult()?.maxFileSizeBytes ?? 0)')
  })
})
