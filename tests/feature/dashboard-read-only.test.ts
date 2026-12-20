import { beforeAll, describe, expect, it } from 'bun:test'
import { authCookieName, createToken } from '@stacksjs/auth'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config, enterRequestScope, installRequestScope } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { freshDatabase } from '../support/database'
import { clientValue, renderView } from '../support/render'

const onPostgres = config.database?.default === 'postgres'
const adminRole = config.auth?.adminRole
const guard = adminRole && typeof adminRole === 'object' ? (adminRole.guard ?? 'web') : 'web'
const adminName = adminRole && typeof adminRole === 'object' ? (adminRole.name ?? 'admin') : 'admin'

/** Render a dashboard page for a visitor who presents `token` in the auth cookie. */
async function renderAs(page: string, token: string): Promise<string> {
  installRequestScope()
  enterRequestScope(new Request(`http://guardian.test/dashboard/${page}`, { headers: { cookie: `${authCookieName()}=${token}` } }))
  return renderView(`dashboard/${page}`)
}

/**
 * Each button that calls one of `handlers`: by its own click handler, or as the submit button of a
 * form whose submit handler it is.
 */
function controls(html: string, handlers: RegExp): string[] {
  const found: string[] = []
  for (const form of html.matchAll(/<form\b[^>]*@submit\.prevent="([^"]*)"[^>]*>([\s\S]*?)<\/form>/g)) {
    if (handlers.test(form[1]!))
      found.push(...(form[2]!.match(/<button\b[^>]*type="submit"[^>]*>/g) ?? []))
  }
  for (const tag of html.match(/<button\b[^>]*>/g) ?? []) {
    if (handlers.test(tag.match(/@click="([^"]*)"/)?.[1] ?? ''))
      found.push(tag)
  }
  return found
}

describe.skipIf(onPostgres)('the dashboard for a read-only visitor', () => {
  const tokens: Record<'operator' | 'viewer', string> = { operator: '', viewer: '' }

  beforeAll(async () => {
    await freshDatabase()
    for (const [who, role] of [['operator', adminName], ['viewer', 'viewer']] as const) {
      const user = await User.create({ name: who, email: `${who}@example.com`, password: 'Correct-horse-9-battery' }) as { id: number }
      if (!await findRole(role, guard))
        await createRole(role, guard)
      await assignRole(user.id, role, guard)
      tokens[who] = (await createToken(user.id, 'dashboard')).plainTextToken
    }
  }, 60_000)

  it('turns off the controls that change something, and says so', async () => {
    const html = await renderAs('settings', tokens.viewer)
    expect(clientValue(html, 'canMutate')).toBe(false)
    expect(html).toContain('Signed in with read-only access.')
    expect(html).toContain('Read-only (viewer)')
    const changing = controls(html, /^(saveSettings|addAlertChannel|runAlertSweep|saveRetention|runPruneNow)\(/)
    expect(changing.length).toBe(5)
    for (const tag of changing)
      expect(tag).toContain(':disabled="!canMutate')
  }, 60_000)

  it('leaves the controls that only read alone', async () => {
    const waf = await renderAs('waf', tokens.viewer)
    for (const tab of controls(waf, /^activeTab\.set\(/))
      expect(tab).not.toContain('canMutate')
    const quarantine = await renderAs('quarantine', tokens.viewer)
    for (const filter of controls(quarantine, /^showState\(/))
      expect(filter).not.toContain('canMutate')
    const policies = await renderAs('policies', tokens.viewer)
    expect(controls(policies, /^runPolicySimulation\(/)[0]).not.toContain('canMutate')
  }, 60_000)

  it('offers an operator every control', async () => {
    const html = await renderAs('settings', tokens.operator)
    expect(clientValue(html, 'canMutate')).toBe(true)
    expect(html).not.toContain('Signed in with read-only access.')
    expect(html).toContain('Operator console')
  }, 60_000)
})
