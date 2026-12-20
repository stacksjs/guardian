import { describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import path from 'node:path'

const layouts = path.resolve(import.meta.dir, '../../resources/views/layouts')

function tokens(css: string, selector: RegExp): Record<string, string> {
  const block = css.match(selector)?.[1] ?? ''
  return Object.fromEntries([...block.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})/gi)].map(m => [m[1]!, m[2]!.toLowerCase()]))
}

/** The colour and background of one rule, as the token names it uses. */
function pair(css: string, selector: string): { fg: string, bg: string } {
  const rule = css.match(new RegExp(`${selector.replace(/[.]/g, '\\.')}\\s*\\{([^}]*)\\}`))?.[1] ?? ''
  const fg = rule.match(/(?:^|;)\s*color:\s*var\(--([\w-]+)\)/)?.[1]
  const bg = rule.match(/background:\s*var\(--([\w-]+)\)/)?.[1]
  expect({ selector, fg, bg }).toEqual({ selector, fg: expect.any(String), bg: expect.any(String) })
  return { fg: fg!, bg: bg! }
}

function luminance(hex: string): number {
  const channel = (i: number): number => {
    const c = Number.parseInt(hex.slice(i, i + 2), 16) / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi! + 0.05) / (lo! + 0.05)
}

const cases: Array<{ layout: string, selectors: string[] }> = [
  { layout: 'dashboard.stx', selectors: ['.gd-btn-primary', '.gd-btn-danger', '.gd-badge-critical', '.gd-badge-danger', '.gd-badge-warn, .gd-badge-stale', '.gd-badge-ok, .gd-badge-healthy', '.gd-nav-active'] },
  { layout: 'tray-shell.stx', selectors: ['.tray-btn-primary', '.tray-pill-danger'] },
]

describe('text on the dashboard and tray fills', () => {
  for (const { layout, selectors } of cases) {
    const css = readFileSync(path.join(layouts, layout), 'utf8')
    const themes = {
      light: tokens(css, /:root\s*\{([^}]*)\}/),
      dark: { ...tokens(css, /:root\s*\{([^}]*)\}/), ...tokens(css, /\.dark, html\.dark\s*\{([^}]*)\}/) },
    }

    it(`meets the 4.5:1 minimum in both themes (${layout})`, () => {
      for (const selector of selectors) {
        const { fg, bg } = pair(css, selector)
        for (const [theme, colours] of Object.entries(themes)) {
          const ratio = Math.round(contrast(colours[fg]!, colours[bg]!) * 100) / 100
          expect({ layout, selector, theme, enough: ratio >= 4.5, ratio }).toEqual({ layout, selector, theme, enough: true, ratio })
        }
      }
    })
  }

  it('shows a focus ring on every kind of control reached from the keyboard', () => {
    const dashboard = readFileSync(path.join(layouts, 'dashboard.stx'), 'utf8')
    for (const control of ['.gd-btn', '.gd-icon-btn', '.gd-nav-item', '.gd-link'])
      expect(dashboard).toContain(`${control}:focus-visible`)
    expect(readFileSync(path.join(layouts, 'tray-shell.stx'), 'utf8')).toContain('.tray-btn:focus-visible')
  })
})
