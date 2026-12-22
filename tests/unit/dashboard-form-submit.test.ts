import { describe, expect, it } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { oneLineTags } from '../support/render'

const root = path.resolve(import.meta.dir, '../../resources/views')
const pages = [
  ...readdirSync(path.join(root, 'dashboard')).filter(f => f.endsWith('.stx')).map(f => `dashboard/${f}`),
  'layouts/dashboard.stx',
]

/** The source of a dashboard page, without its scripts. */
function markup(page: string): string {
  return oneLineTags(readFileSync(path.join(root, page), 'utf8').replace(/<script\b[\s\S]*?<\/script>/g, ''))
}

/** The text fields of the markup that sit outside every form. */
function looseFields(html: string): string[] {
  const outside = html.replace(/<form\b[\s\S]*?<\/form>/g, '')
  return (outside.match(/<(?:input|textarea|select)\b[^>]*>/g) ?? []).filter(tag => !/type="checkbox"/.test(tag))
}

describe('dashboard forms', () => {
  it('put every field in a form, so Enter submits it and the browser checks it first', () => {
    for (const page of pages)
      expect({ page, loose: looseFields(markup(page)) }).toEqual({ page, loose: [] })
  })

  it('submit through the form, never through a click handler on the submit button', () => {
    for (const page of pages) {
      const html = markup(page)
      for (const button of html.match(/<button\b[^>]*type="submit"[^>]*>/g) ?? [])
        expect({ page, button, click: /@click=/.test(button) }).toEqual({ page, button, click: false })
      for (const form of html.match(/<form\b[^>]*>/g) ?? [])
        expect({ page, form, submits: /@submit\.prevent="[^"]+"/.test(form) }).toEqual({ page, form, submits: true })
    }
  })

  it('ask the browser to check what the server would refuse', () => {
    const field = (page: string, id: string): string => markup(page).match(new RegExp(`<(?:input|select)[^>]*id="${id}"[^>]*>`))?.[0] ?? ''
    expect(field('dashboard/hosts.stx', 'sup-reason')).toContain('required minlength="4" maxlength="1000"')
    expect(field('dashboard/policies.stx', 'pol-name')).toContain('required maxlength="120"')
    expect(field('dashboard/waf.stx', 'wiz-reason')).toContain('required minlength="4" maxlength="500"')
    expect(field('dashboard/waf.stx', 'wiz-rule')).toContain('required min="1" max="9999999" step="1"')
    expect(field('dashboard/settings.stx', 'al-name')).toContain('required')
    expect(field('dashboard/settings.stx', 'al-url')).toContain(':required="channelKind() !== \'email\'"')
    expect(field('dashboard/settings.stx', 'al-email')).toContain(':required="channelKind() === \'email\'"')
    expect(field('dashboard/feeds.stx', 'mb-key')).toContain('minlength="8"')
  })
})

describe('dashboard labels', () => {
  it('name the field they label, by holding it or by its id', () => {
    for (const page of pages) {
      const html = markup(page)
      const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]))
      for (const label of html.matchAll(/<label\b([^>]*)>([\s\S]*?)<\/label>/g)) {
        const target = label[1]!.match(/\bfor="([^"]+)"/)?.[1]
        const named = target ? ids.has(target) : /<(?:input|select|textarea)\b/.test(label[2]!)
        expect({ page, label: label[0].slice(0, 120), named }).toEqual({ page, label: label[0].slice(0, 120), named: true })
      }
    }
  })
})
