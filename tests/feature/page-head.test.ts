import { describe, expect, it } from 'bun:test'
import type { AnalyticsConfig } from '@stacksjs/types'
import { injectsAnalyticsHead } from '@stacksjs/analytics'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import { APP_PALETTE, SITE_PALETTE } from '../../resources/theme/palette'
import { renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'

function render(view: string): Promise<string> {
  installRequestScope()
  enterRequestScope(new Request('http://guardian.test/'))
  return renderView(view)
}

function head(html: string): string {
  return html.slice(0, html.indexOf('</head>'))
}

describe.skipIf(onPostgres)('the head of a page', () => {
  it('describes the public site on a public page', async () => {
    const page = head(await render('privacy'))
    expect(page).not.toContain('noindex')
    expect(page).toContain('property="og:title"')
    expect(page).toContain('application/ld+json')
  }, 60_000)

  it('keeps a signed-in dashboard page out of search, with none of the public site metadata', async () => {
    const page = head(await render('dashboard/detections'))
    expect(page).toContain('<meta name="robots" content="noindex, nofollow">')
    expect(page).not.toMatch(/rel="canonical"|property="og:|name="twitter:|application\/ld\+json/)
  }, 60_000)

  it('carries no analytics tag on any page, as the privacy page says', () => {
    // The production server adds the tag only when config.analytics.injectHead is set, on the
    // paths injectsAnalyticsHead approves; stx adds one only from an analytics block in its own
    // config, which Guardian does not have.
    const analytics = config.analytics as AnalyticsConfig
    expect(analytics.enabled).toBe(false)
    expect(analytics.injectHead).not.toBe(true)
    for (const path of ['/', '/privacy', '/dashboard', '/dashboard/detections', '/app/tray'])
      expect(injectsAnalyticsHead(analytics, path)).toBe(false)
  })

  it('carries Guardian\'s palette in the head of the site, the dashboard and the tray', async () => {
    const site = head(await render('privacy'))
    expect(site).toContain(`--accent: ${APP_PALETTE.accent.light};`)
    expect(site).toContain(`--muted: ${SITE_PALETTE.muted.light};`)
    expect(site).toContain('--diagram:')

    for (const view of ['dashboard/detections', 'app/tray']) {
      const page = head(await render(view))
      expect({ view, accent: page.includes(`--accent: ${APP_PALETTE.accent.light};`) }).toEqual({ view, accent: true })
      expect({ view, muted: page.includes(`--muted: ${APP_PALETTE.muted.light};`) }).toEqual({ view, muted: true })
      expect({ view, dark: page.includes(`--canvas: ${APP_PALETTE.canvas.dark};`) }).toEqual({ view, dark: true })
    }
  }, 60_000)

  it('gives the public address as canonical, and never a local one', async () => {
    const configured = config.app.url
    try {
      config.app.url = 'guardian.stacksjs.com'
      const published = head(await render('privacy'))
      expect(published).toMatch(/<link rel="canonical" href="https:\/\/guardian\.stacksjs\.com\/[^"]*">/)
      expect(published).toContain('content="https://guardian.stacksjs.com/og-image.png"')

      for (const local of ['guardian.localhost', 'http://localhost:3000', 'http://127.0.0.1:3917']) {
        config.app.url = local
        const page = head(await render('privacy'))
        expect({ local, canonical: /rel="canonical"|property="og:url"/.test(page) }).toEqual({ local, canonical: false })
        expect(page).not.toContain('localhost')
        expect(page).not.toContain('127.0.0.1')
      }
    }
    finally {
      config.app.url = configured
    }
  }, 60_000)
})

