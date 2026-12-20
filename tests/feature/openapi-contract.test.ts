import { beforeAll, describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import * as path from 'node:path'
import { listRegisteredRoutes } from '@stacksjs/router'
import { http } from '@stacksjs/testing'
import appRoutes from '../../app/Routes'

interface Spec {
  openapi: string
  info: { title: string, version: string }
  components: { securitySchemes: Record<string, unknown> }
  paths: Record<string, Record<string, { summary?: string, tags?: string[] }>>
}

const METHODS = ['get', 'post', 'put', 'patch', 'delete'] as const

/**
 * The routes Guardian's own route files register, as `METHOD /path`. The files are transpiled
 * first, which drops their comments, so a route written in a comment (routes/api.ts shows
 * `route.get('/hello', ...)` in one) is not counted as registered.
 */
function declaredRoutes(): string[] {
  const transpiler = new Bun.Transpiler({ loader: 'ts' })
  const routes: string[] = []
  for (const [file, entry] of Object.entries(appRoutes)) {
    const prefix = `/${typeof entry === 'string' ? 'api' : entry.prefix}`.replace(/\/+$/, '')
    const source = transpiler.transformSync(readFileSync(path.resolve(import.meta.dir, '../../routes', `${file}.ts`), 'utf8'))
    for (const match of source.matchAll(/\broute\.(get|post|put|patch|delete)\(\s*(["'`])([^"'`]+)\2/g))
      routes.push(`${match[1]!.toUpperCase()} ${prefix}${match[3]}`)
  }
  return routes
}

/** The first two segments of a route's path: `/api/operator`, `/api/hosts`. */
function area(route: string): string {
  return route.split(' ')[1]!.split('/').slice(0, 3).join('/')
}

describe('Guardian OpenAPI 3.1.0 specification and route contract (#63)', () => {
  let spec: Spec
  let documented: string[]
  let registered: Set<string>
  let declared: string[]

  beforeAll(async () => {
    const res = await http.get('/api/openapi.json')
    expect(res.status).toBe(200)
    spec = await res.json() as Spec
    documented = Object.entries(spec.paths).flatMap(([p, operations]) =>
      Object.keys(operations).filter(m => (METHODS as readonly string[]).includes(m)).map(m => `${m.toUpperCase()} ${p}`))
    registered = new Set(listRegisteredRoutes().map(r => `${r.method.toUpperCase()} ${r.path}`))
    declared = declaredRoutes()
  })

  it('serves an OpenAPI 3.1.0 document with Guardian\'s security schemes', () => {
    expect(spec.openapi).toBe('3.1.0')
    expect(spec.info.title).toContain('Guardian')
    for (const scheme of ['hostBearer', 'operatorSession', 'viewerSession'])
      expect(spec.components.securitySchemes[scheme]).toBeDefined()
  })

  it('reads every route Guardian registers from its route files', () => {
    // The read must agree with the router: a registration it missed (a path built at run time,
    // a new route file) would otherwise be absent from both sides of the comparison below.
    expect(declared.length).toBeGreaterThan(35)
    expect(new Set(declared).size).toBe(declared.length)
    const areas = new Set(declared.map(area))
    const registeredInAreas = [...registered].filter(r => areas.has(area(r))).sort()
    expect(registeredInAreas).toEqual([...declared].sort())
  })

  it('documents every route Guardian registers, with a summary', () => {
    const undocumented = declared.filter(r => !documented.includes(r))
    expect(undocumented).toEqual([])
    for (const r of declared) {
      const [method, p] = r.split(' ') as [string, string]
      expect(typeof spec.paths[p]?.[method.toLowerCase()]?.summary).toBe('string')
    }
  })

  it('documents nothing that is not a route Guardian registers', () => {
    expect(documented.filter(op => !declared.includes(op) || !registered.has(op))).toEqual([])
  })
})
