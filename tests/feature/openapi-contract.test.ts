import { describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { http } from '@stacksjs/testing'

function extractRouteRegistrations(filePath: string, prefix: string): Array<{ method: string, path: string }> {
  const src = fs.readFileSync(filePath, 'utf8')
  const matches = [...src.matchAll(/route\.(get|post|put|patch|delete)\(\s*'([^']+)'/g)]
  return matches.map(m => ({
    method: m[1]!.toLowerCase(),
    path: `${prefix}${m[2]!}`,
  }))
}

describe('Guardian OpenAPI 3.1.0 specification and route contract (#63)', () => {
  it('serves a valid OpenAPI 3.1.0 document at GET /api/openapi.json covering every registered route', async () => {
    const res = await http.get('/api/openapi.json')
    expect(res.status).toBe(200)
    const spec = await res.json() as {
      openapi: string
      info: { title: string, version: string }
      components: { securitySchemes: Record<string, unknown> }
      paths: Record<string, Record<string, { summary?: string, tags?: string[] }>>
    }

    expect(spec.openapi).toBe('3.1.0')
    expect(spec.info.title).toContain('Guardian')
    expect(spec.components.securitySchemes.hostBearer).toBeDefined()
    expect(spec.components.securitySchemes.operatorSession).toBeDefined()
    expect(spec.components.securitySchemes.viewerSession).toBeDefined()

    const root = path.resolve(import.meta.dir, '../..')
    const expectedRoutes = [
      ...extractRouteRegistrations(path.join(root, 'routes/api.ts'), '/api'),
      ...extractRouteRegistrations(path.join(root, 'routes/guardian.ts'), '/api'),
      ...extractRouteRegistrations(path.join(root, 'routes/operator.ts'), '/api/operator'),
    ]

    expect(expectedRoutes.length).toBeGreaterThan(35)
    for (const r of expectedRoutes) {
      const pathEntry = spec.paths[r.path]
      expect(pathEntry).toBeDefined()
      expect(pathEntry?.[r.method]).toBeDefined()
      expect(typeof pathEntry?.[r.method]?.summary).toBe('string')
    }
  })
})
