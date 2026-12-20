import { describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import path from 'node:path'

const root = path.resolve(import.meta.dir, '../..')
const securityTxt = readFileSync(path.join(root, 'public/.well-known/security.txt'), 'utf8')
const privacyPage = readFileSync(path.join(root, 'resources/views/privacy.stx'), 'utf8')

function fields(name: string): string[] {
  return [...securityTxt.matchAll(new RegExp(`^${name}: (.+)$`, 'gm'))].map(m => m[1]!.trim())
}

// RFC 9116: Contact and exactly one Expires are required, and a file past its Expires is stale.
describe('security.txt', () => {
  it('names a contact, and the same one the privacy page gives', () => {
    const contacts = fields('Contact')
    expect(contacts.length).toBeGreaterThan(0)
    for (const contact of contacts) {
      expect(contact).toMatch(/^(?:mailto:|https:\/\/)/)
      expect(privacyPage).toContain(contact.startsWith('mailto:') ? `href="${contact}"` : contact)
    }
  })

  it('has not expired, and is renewed a month before it does', () => {
    const expires = fields('Expires')
    expect(expires.length).toBe(1)
    const at = Date.parse(expires[0]!)
    expect(Number.isNaN(at)).toBe(false)
    expect(at - Date.now()).toBeGreaterThan(30 * 24 * 60 * 60 * 1000)
    // The RFC recommends no more than a year ahead.
    expect(at - Date.now()).toBeLessThan(366 * 24 * 60 * 60 * 1000)
  })

  it('points at the policy section that exists', () => {
    expect(fields('Policy')).toEqual(['https://guardian.stacksjs.com/privacy#security'])
    expect(privacyPage).toContain('id="security"')
  })
})
