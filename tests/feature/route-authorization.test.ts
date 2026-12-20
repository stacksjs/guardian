import { beforeAll, describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'
const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'

type Method = 'post' | 'put' | 'patch' | 'delete'

interface Route { method: Method, path: string }

/**
 * Every route a file declares that changes something, read from the source, so a route added
 * later is checked without anyone remembering to list it here.
 */
function mutationRoutes(file: string, prefix: string): Route[] {
  const source = readFileSync(path.resolve(import.meta.dir, '../../routes', file), 'utf8')
    .split('\n')
    .filter(line => !line.trimStart().startsWith('//'))
    .join('\n')
  return [...source.matchAll(/\broute\.(post|put|patch|delete)\(\s*'([^']+)'/g)]
    .map(m => ({ method: m[1] as Method, path: `${prefix}${m[2]!.replace(/\{site\}/g, 'probe.test').replace(/\{[^}]+\}/g, '1')}` }))
}

const operatorRoutes = mutationRoutes('operator.ts', '/api/operator')
const hostRoutes = mutationRoutes('guardian.ts', '/api')

/**
 * Operator routes that only read, sent as a POST for the size of what they read, which a viewer may
 * use. (A policy diff only reads too, but it previews an edit that only an operator can make.)
 */
const VIEWER_READS = new Set(['/api/operator/policies/simulate'])

/** The host routes an operator calls from the dashboard, as opposed to an enrolled host. */
const OPERATOR_HOST_ROUTES = new Set(['/api/hosts/enrolment-tokens', '/api/hosts/1/rotate', '/api/hosts/1/revoke'])

/** Enrolment: the single-use token in the body is the credential, so it has no session to refuse. */
const ENROL = '/api/hosts/enrol'

async function send(route: Route, actingAs?: { id: number }): Promise<number> {
  const res = await http[route.method](route.path, { ...(actingAs ? { actingAs } : {}), body: {} })
  return res.status
}

async function userWithRole(email: string, role?: string): Promise<{ id: number }> {
  const user = await User.create({ name: email.split('@')[0], email, password: 'password-for-route-authorization' }) as { id: number }
  if (role) {
    if (!await findRole(role, guard))
      await createRole(role, guard)
    await assignRole(user.id, role, guard)
  }
  return user
}

describe.skipIf(onPostgres)('every route that changes something checks who is asking', () => {
  const users: Record<'viewer' | 'auditor' | 'plain', { id: number }> = { viewer: { id: 0 }, auditor: { id: 0 }, plain: { id: 0 } }

  beforeAll(async () => {
    await freshDatabase()
    users.viewer = await userWithRole('route-viewer@example.test', 'viewer')
    users.auditor = await userWithRole('route-auditor@example.test', 'auditor')
    users.plain = await userWithRole('route-plain@example.test')
  }, 60_000)

  it('finds the routes it checks', () => {
    expect(operatorRoutes.length).toBeGreaterThanOrEqual(30)
    expect(hostRoutes.some(r => r.path === '/api/ingest/scans')).toBe(true)
    for (const read of VIEWER_READS)
      expect(operatorRoutes.some(r => r.path === read)).toBe(true)
  })

  it('refuses a caller who is not signed in, on every operator route that changes something', async () => {
    for (const route of operatorRoutes) {
      const status = await send(route)
      expect({ route, status }).toEqual({ route, status: 401 })
    }
  }, 120_000)

  it('refuses a viewer, an auditor and an account with no role, except where the route only reads', async () => {
    for (const [who, user] of Object.entries(users)) {
      for (const route of operatorRoutes) {
        const status = await send(route, user)
        if (VIEWER_READS.has(route.path) && who !== 'plain')
          expect({ who, route, refused: status === 401 || status === 403 }).toEqual({ who, route, refused: false })
        else
          expect({ who, route, status }).toEqual({ who, route, status: 403 })
      }
    }
  }, 300_000)

  it('refuses a host route to a caller with no host credential', async () => {
    for (const route of hostRoutes) {
      if (route.path === ENROL)
        continue
      const status = await send(route)
      expect({ route, status }).toEqual({ route, status: 401 })
    }
  }, 120_000)

  it('keeps the operator\'s host actions from a viewer', async () => {
    for (const route of hostRoutes.filter(r => OPERATOR_HOST_ROUTES.has(r.path))) {
      const status = await send(route, users.viewer)
      expect({ route, status }).toEqual({ route, status: 403 })
    }
  }, 60_000)

  it('enrols nothing without a valid enrolment token', async () => {
    const status = await send({ method: 'post', path: ENROL })
    expect(status).toBeGreaterThanOrEqual(400)
    expect(status).toBeLessThan(500)
  }, 60_000)
})
