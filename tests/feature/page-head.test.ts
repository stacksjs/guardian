import { describe, expect, it } from 'bun:test'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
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

