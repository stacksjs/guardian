import { describe, expect, it } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

const views = path.resolve(import.meta.dir, '../../resources/views')
const pages = readdirSync(path.join(views, 'dashboard')).filter(f => f.endsWith('.stx')).map(f => ({ page: f, source: readFileSync(path.join(views, 'dashboard', f), 'utf8') }))

/** Each top-level function of a page's scripts, by name. */
function functionsOf(source: string): Array<{ name: string, body: string }> {
  return [...source.matchAll(/^(?:async )?function (\w+)\([\s\S]*?^\}$/gm)].map(m => ({ name: m[1]!, body: m[0] }))
}

// refresh() renders the page again and runs its script afresh, so anything the page kept in its
// own state is gone once it returns.
describe('a dashboard change that re-renders the page', () => {
  it('confirms itself with a toast once the page is back, not with page state set before', () => {
    let refreshing = 0
    for (const { page, source } of pages) {
      for (const { name, body } of functionsOf(source)) {
        const at = body.indexOf('await refresh()')
        if (at < 0)
          continue
        refreshing++
        const before = body.slice(body.lastIndexOf('try {', at), at)
        expect({ page, name, setsMessage: /\b(?:message|feedback)\.set\((?!'')/.test(before) }).toEqual({ page, name, setsMessage: false })
      }
    }
    expect(refreshing).toBeGreaterThan(15)
    expect(readFileSync(path.join(views, 'layouts/dashboard.stx'), 'utf8')).toContain('<ToastOutlet')
  })

  it('is never one whose answer is shown only once', () => {
    const oneTime: Record<string, string[]> = { 'hosts.stx': ['mintToken', 'rotateHostKey'], 'waf.stx': ['submitExclusion'] }
    for (const [page, names] of Object.entries(oneTime)) {
      const source = pages.find(p => p.page === page)!.source
      for (const name of names) {
        const fn = functionsOf(source).find(f => f.name === name)
        expect(fn).toBeDefined()
        expect({ page, name, refreshes: fn!.body.includes('refresh()') }).toEqual({ page, name, refreshes: false })
      }
    }
  })
})
