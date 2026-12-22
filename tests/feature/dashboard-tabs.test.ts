import { beforeAll, describe, expect, it } from 'bun:test'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import { freshDatabase } from '../support/database'
import { renderView } from '../support/render'

function render(view: string): Promise<string> {
  installRequestScope()
  enterRequestScope(new Request('http://guardian.test/'))
  return renderView(view)
}

describe('section switches and filters', () => {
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

  it('mark the quarantine state filter as links, the one shown as the current one, not tabs', async () => {
    const page = await render('dashboard/quarantine')
    expect(page).not.toContain('role="tablist"')
    const filter = page.match(/<nav [^>]*aria-label="Show files by state"[\s\S]*?<\/nav>/)![0]
    expect([...filter.matchAll(/href="([^"]+)"[^>]*aria-current="true"/g)].map(m => m[1])).toEqual(['/dashboard/quarantine'])
    for (const state of ['held', 'restored', 'deleted'])
      expect(filter).toContain(`href="/dashboard/quarantine?state=${state}"`)
  }, 60_000)

  it('mark the page in the navigation, and say whether the menu is open and the dark theme on', async () => {
    const page = await render('dashboard/hosts')
    const current = [...page.matchAll(/<a href="([^"]+)" aria-current="page"/g)].map(m => m[1])
    expect(current).toEqual(['/dashboard/hosts'])
    expect(page).toContain('aria-controls="dashboard-nav" :aria-expanded="mobileNavOpen() ? \'true\' : \'false\'"')
    expect(page).toContain('<aside id="dashboard-nav"')
    const themeToggles = page.match(/aria-label="Dark theme" :aria-pressed="darkTheme\(\) \? 'true' : 'false'"/g) ?? []
    expect(themeToggles.length).toBe(2)
    expect(page).not.toContain('Toggle color theme')
  }, 60_000)
})

