import { beforeAll, describe, expect, it } from 'bun:test'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

function render(view: string): Promise<string> {
  installRequestScope()
  enterRequestScope(new Request('http://guardian.test/'))
  return renderView(view)
}

describe.skipIf(onPostgres)('section switches and filters', () => {
  beforeAll(async () => {
    await freshDatabase()
  }, 60_000)

  it('give the WAF sections a tab list whose every tab names the panel it shows', async () => {
    const page = await render('dashboard/waf')
    const tabs = [...page.matchAll(/<(?:button|a)\b[^>]*role="tab"[^>]*>/g)].map(m => m[0])
    expect(tabs.length).toBe(5)
    for (const tab of tabs) {
      const id = tab.match(/id="(waf-tab-[\w]+)"/)?.[1]
      expect(id).toBeDefined()
      expect(tab).toContain('moveBetweenTabs($event)')
      expect(tab).toMatch(/aria-selected|:aria-selected/)
    }
    for (const panel of ['sites', 'events', 'rulesets', 'wizard', 'fleet'])
      expect(page).toContain(`id="waf-panel-${panel}" role="tabpanel" aria-labelledby="waf-tab-${panel}"`)
  }, 60_000)

  it('mark the quarantine state filter as a group of pressed buttons, not tabs', async () => {
    const page = await render('dashboard/quarantine')
    expect(page).not.toContain('role="tablist"')
    expect(page).toContain('role="group" aria-label="Show files by state"')
    for (const state of ['all', 'held', 'restored', 'deleted'])
      expect(page).toContain(`:aria-pressed="stateFilter() === '${state}' ? 'true' : 'false'"`)
  }, 60_000)
})
