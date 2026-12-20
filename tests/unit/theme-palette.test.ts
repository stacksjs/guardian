import { describe, expect, it } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { APP_PALETTE, paletteCss, SITE_PALETTE } from '../../resources/theme/palette'

const layouts = path.resolve(import.meta.dir, '../../resources/views/layouts')

describe('Guardian\'s palette', () => {
  it('sets every colour for the light default, the theme switch and the system preference', () => {
    const css = paletteCss(APP_PALETTE)
    for (const [name, shade] of Object.entries(APP_PALETTE)) {
      expect(css).toContain(`--${name}: ${shade.light};`)
      expect(css.split(`--${name}: ${shade.dark};`)).toHaveLength(3)
    }
    expect(css).toContain('.dark, html.dark {')
    expect(css).toContain(':root:not(.light) {')
  })

  it('gives the public site the app\'s colours, apart from the ones it states', () => {
    const own = new Set(['muted', 'diagram', 'connector'])
    const app: Record<string, unknown> = APP_PALETTE
    for (const [name, shade] of Object.entries(SITE_PALETTE)) {
      if (!own.has(name))
        expect({ name, shade }).toEqual({ name, shade: app[name] as typeof shade })
    }
  })

  it('is declared in no layout, which take it from <ThemePalette />', () => {
    for (const file of readdirSync(layouts).filter(f => f.endsWith('.stx'))) {
      const source = readFileSync(path.join(layouts, file), 'utf8')
      const declared = [...source.matchAll(/--(?:canvas|surface|text|muted|border|accent|button|danger|warn|ok)[\w-]*\s*:/g)].map(m => m[0])
      expect({ file, declared }).toEqual({ file, declared: [] })
      if (/--(?:canvas|accent|muted)\b/.test(source))
        expect({ file, usesThePalette: source.includes('<ThemePalette') }).toEqual({ file, usesThePalette: true })
    }
  })
})
