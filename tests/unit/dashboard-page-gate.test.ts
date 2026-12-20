import { describe, expect, it } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

const dashboardViews = path.resolve(import.meta.dir, '../../resources/views/dashboard')

/** Every page under resources/views/dashboard, at any depth. */
function dashboardPages(dir = dashboardViews): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry =>
    entry.isDirectory() ? dashboardPages(path.join(dir, entry.name)) : entry.name.endsWith('.stx') ? [path.join(dir, entry.name)] : [])
}

/** The middleware a page declares, read the way stx-serve reads it. */
function declaredMiddleware(source: string): string[] {
  const meta = source.match(/definePageMeta\s*\(\s*\{[\s\S]*?\}\s*\)/)
  const list = meta?.[0].match(/middleware\s*:\s*\[([^\]]*)\]/)
  return list ? [...list[1]!.matchAll(/['"]([^'"]+)['"]/g)].map(m => m[1]!) : []
}

describe('dashboard pages', () => {
  // stx renders a page's server script before anything else, and a page without
  // definePageMeta is public: these pages read fleet data in that script.
  it('each require a signed-in operator, viewer or auditor', () => {
    const pages = dashboardPages()
    expect(pages.length).toBeGreaterThanOrEqual(10)
    for (const page of pages)
      expect({ page: path.relative(dashboardViews, page), middleware: declaredMiddleware(readFileSync(page, 'utf8')) })
        .toEqual({ page: path.relative(dashboardViews, page), middleware: ['auth', 'viewer'] })
  })
})
