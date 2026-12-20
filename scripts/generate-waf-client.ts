#!/usr/bin/env bun
/**
 * Generate the typed federated zig-waf fleet client from zig-waf's OpenAPI `api-v1.json` (P10.15).
 *
 * Fails with a non-zero exit code if the OpenAPI document removes or breaks any endpoint or field
 * that Guardian relies on. Run with `--check` in CI to verify contract compatibility and freshness.
 *
 * The spec is vendored at app/Guardian/waf-api-v1.json, and waf-api-v1.source.json records the
 * zig-waf commit it was copied from. `--check` also verifies the copy against that commit when a
 * zig-waf checkout is at hand (scripts/lib/zig-waf-upstream.ts).
 *
 * Usage:
 *   bun scripts/generate-waf-client.ts [--sync] [--spec path/to/api-v1.json] [--check]
 */
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'
import { cleanHeadCommit, resolveZigWafRepo, upstreamFileAt, ZIG_WAF_REPOSITORY } from './lib/zig-waf-upstream'

export interface OpenApiSpec {
  info?: { title?: string, version?: string }
  paths?: Record<string, Record<string, unknown>>
  components?: {
    schemas?: Record<string, OpenApiSchema>
  }
}

export interface OpenApiSchema {
  type?: string | string[]
  enum?: Array<string | number>
  properties?: Record<string, OpenApiSchema>
  required?: string[]
  items?: OpenApiSchema
  additionalProperties?: boolean | OpenApiSchema
  $ref?: string
  nullable?: boolean
  description?: string
}

/**
 * Endpoints and schema fields Guardian depends on. Removing or breaking any of these fails the
 * build so spec drift cannot silently break federation at runtime.
 */
export const REQUIRED_CONTRACT: {
  paths: Array<{ path: string, methods: string[] }>
  schemaFields: Record<string, string[]>
} = {
  paths: [
    { path: '/health', methods: ['get'] },
    { path: '/nodes', methods: ['get', 'post'] },
    { path: '/nodes/{node_id}', methods: ['get'] },
    { path: '/policies', methods: ['get', 'post'] },
    { path: '/policies/{name}/exclusions', methods: ['get', 'post'] },
    { path: '/policies/{name}/versions/{version}', methods: ['get'] },
    { path: '/policies/{name}/versions/{version}/rules', methods: ['get'] },
    { path: '/rollouts/{name}', methods: ['get'] },
    { path: '/rollouts/{name}/advance', methods: ['post'] },
    { path: '/rollouts/{name}/assign', methods: ['post'] },
    { path: '/rollouts/{name}/drift', methods: ['get'] },
    { path: '/events', methods: ['get'] },
    { path: '/events/export', methods: ['get'] },
    { path: '/enrollment-tokens', methods: ['post'] },
    { path: '/certificates/rotation-due', methods: ['get'] },
    { path: '/metrics', methods: ['get'] },
    { path: '/alerts', methods: ['get'] },
  ],
  schemaFields: {
    Health: ['status'],
    Node: ['node_id', 'hostname', 'status'],
    NodeList: ['nodes'],
    Policy: ['name', 'latest_version'],
    PolicyList: ['policies'],
    PolicyVersion: ['version'],
    Rule: ['id'],
    RuleList: ['rules'],
    Exclusion: ['rule_id'],
    ExclusionList: ['exclusions'],
    RolloutState: ['name', 'version', 'assigned', 'healthy'],
    Drift: ['node_id'],
    DriftList: ['count', 'drifted'],
    Event: ['id', 'node_id', 'action', 'occurred_at'],
    EventPage: ['events'],
    EnrollmentToken: ['label', 'secret', 'expires_at'],
    RotationDueList: ['node_ids', 'within_seconds'],
  },
}

/** Validate that `spec` satisfies every path, method, and schema field Guardian requires. */
export function validateContract(spec: OpenApiSpec): string[] {
  const errors: string[] = []
  const paths = spec.paths ?? {}
  const schemas = spec.components?.schemas ?? {}

  for (const req of REQUIRED_CONTRACT.paths) {
    const pathObj = paths[req.path]
    if (!pathObj) {
      errors.push(`Missing required path: ${req.path}`)
      continue
    }
    for (const method of req.methods) {
      if (!(method in pathObj))
        errors.push(`Missing required method ${method.toUpperCase()} on ${req.path}`)
    }
  }

  for (const [schemaName, fields] of Object.entries(REQUIRED_CONTRACT.schemaFields)) {
    const schema = schemas[schemaName]
    if (!schema) {
      errors.push(`Missing required schema: ${schemaName}`)
      continue
    }
    const props = schema.properties ?? {}
    for (const field of fields) {
      if (!(field in props))
        errors.push(`Missing required field "${field}" on schema ${schemaName}`)
    }
  }

  return errors
}

function schemaToTs(schema: OpenApiSchema | undefined, indent = 0): string {
  if (!schema)
    return 'unknown'
  if (schema.$ref) {
    const refName = schema.$ref.split('/').pop() ?? 'unknown'
    return `Waf${refName}`
  }
  if (schema.enum && schema.enum.length > 0)
    return schema.enum.map(v => typeof v === 'string' ? JSON.stringify(v) : String(v)).join(' | ')

  let nullable = Boolean(schema.nullable)
  let rawType = schema.type
  if (Array.isArray(rawType)) {
    nullable = nullable || rawType.includes('null')
    rawType = rawType.find(t => t !== 'null')
  }

  let base: string
  switch (rawType) {
    case 'string':
      base = 'string'
      break
    case 'integer':
    case 'number':
      base = 'number'
      break
    case 'boolean':
      base = 'boolean'
      break
    case 'array':
      base = `Array<${schemaToTs(schema.items, indent)}>`
      break
    case 'object': {
      if (schema.properties && Object.keys(schema.properties).length > 0) {
        const req = new Set(schema.required ?? [])
        const pad = ' '.repeat(indent + 2)
        const closePad = ' '.repeat(indent)
        const lines = Object.entries(schema.properties).map(([key, prop]) => {
          const safeKey = /^[a-z_$][\w$]*$/i.test(key) ? key : JSON.stringify(key)
          const opt = req.has(key) ? '' : '?'
          return `${pad}${safeKey}${opt}: ${schemaToTs(prop, indent + 2)}`
        })
        base = `{\n${lines.join('\n')}\n${closePad}}`
      }
      else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        base = `Record<string, ${schemaToTs(schema.additionalProperties, indent)}>`
      }
      else {
        base = 'Record<string, unknown>'
      }
      break
    }
    default:
      base = 'unknown'
  }
  return nullable ? `${base} | null` : base
}

/** Generate deterministic TypeScript source for the federated zig-waf client. */
export function generateClientSource(spec: OpenApiSpec): string {
  const errors = validateContract(spec)
  if (errors.length > 0)
    throw new Error(`OpenAPI contract check failed:\n- ${errors.join('\n- ')}`)

  const schemas = spec.components?.schemas ?? {}
  const schemaNames = Object.keys(schemas).sort()
  const typeBlocks = schemaNames.map((name) => {
    const schema = schemas[name]!
    if (schema.type === 'object' && schema.properties && Object.keys(schema.properties).length > 0) {
      const req = new Set(schema.required ?? [])
      const fields = Object.entries(schema.properties).map(([key, prop]) => {
        const safeKey = /^[a-z_$][\w$]*$/i.test(key) ? key : JSON.stringify(key)
        const opt = req.has(key) ? '' : '?'
        return `  ${safeKey}${opt}: ${schemaToTs(prop, 2)}`
      })
      return `export interface Waf${name} {\n${fields.join('\n')}\n}`
    }
    return `export type Waf${name} = ${schemaToTs(schema, 0)}`
  })

  return `// @generated by scripts/generate-waf-client.ts from zig-waf api-v1.json (${spec.info?.version ?? '1.0.0'}).
// Do not edit by hand; regenerate with \`bun scripts/generate-waf-client.ts\`.

${typeBlocks.join('\n\n')}

export interface ZigWafClientOptions {
  baseUrl: string
  token?: string
  fetchImpl?: typeof fetch
  timeoutMs?: number
}

export class ZigWafApiError extends Error {
  readonly status: number
  readonly body: unknown

  constructor(status: number, message: string, body?: unknown) {
    super(message)
    this.name = 'ZigWafApiError'
    this.status = status
    this.body = body
  }
}

export class ZigWafFleetClient {
  readonly baseUrl: string
  private readonly token: string | undefined
  private readonly fetchFn: typeof fetch
  private readonly timeoutMs: number

  constructor(options: ZigWafClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\\/+$/, '')
    this.token = options.token
    this.fetchFn = options.fetchImpl ?? fetch
    this.timeoutMs = options.timeoutMs ?? 15_000
  }

  private async request<T>(method: string, routePath: string, body?: unknown, query?: Record<string, string | number | undefined>): Promise<T> {
    const params = new URLSearchParams()
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== '')
          params.set(key, String(value))
      }
    }
    const qs = params.toString()
    const url = \`\${this.baseUrl}/api/v1\${routePath}\${qs ? \`?\${qs}\` : ''}\`
    const headers: Record<string, string> = { Accept: 'application/json' }
    if (this.token)
      headers.Authorization = \`Bearer \${this.token}\`
    if (body !== undefined)
      headers['Content-Type'] = 'application/json'

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const res = await this.fetchFn(url, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      })
      const raw = await res.text()
      let parsed: unknown = null
      if (raw) {
        try {
          parsed = JSON.parse(raw)
        }
        catch {
          parsed = raw
        }
      }
      if (!res.ok) {
        const message = parsed && typeof parsed === 'object' && 'error' in parsed
          ? String((parsed as { error: unknown }).error)
          : \`zig-waf controller HTTP \${res.status} on \${method} \${routePath}\`
        throw new ZigWafApiError(res.status, message, parsed)
      }
      return parsed as T
    }
    finally {
      clearTimeout(timer)
    }
  }

  health(): Promise<WafHealth> {
    return this.request<WafHealth>('GET', '/health')
  }

  listNodes(): Promise<WafNodeList> {
    return this.request<WafNodeList>('GET', '/nodes')
  }

  getNode(nodeId: string): Promise<WafNode> {
    return this.request<WafNode>('GET', \`/nodes/\${encodeURIComponent(nodeId)}\`)
  }

  enrolNode(body: WafEnrollmentRequest): Promise<WafNode> {
    return this.request<WafNode>('POST', '/nodes', body)
  }

  listPolicies(): Promise<WafPolicyList> {
    return this.request<WafPolicyList>('GET', '/policies')
  }

  publishPolicy(body: WafPolicyPublication): Promise<WafPolicyVersion> {
    return this.request<WafPolicyVersion>('POST', '/policies', body)
  }

  getPolicyVersion(name: string, version: string | number): Promise<WafPolicyVersion> {
    return this.request<WafPolicyVersion>('GET', \`/policies/\${encodeURIComponent(name)}/versions/\${encodeURIComponent(String(version))}\`)
  }

  listPolicyRules(name: string, version: string | number): Promise<WafRuleList> {
    return this.request<WafRuleList>('GET', \`/policies/\${encodeURIComponent(name)}/versions/\${encodeURIComponent(String(version))}/rules\`)
  }

  listExclusions(policyName: string): Promise<WafExclusionList> {
    return this.request<WafExclusionList>('GET', \`/policies/\${encodeURIComponent(policyName)}/exclusions\`)
  }

  addExclusion(policyName: string, body: WafExclusionRequest): Promise<WafExclusion> {
    return this.request<WafExclusion>('POST', \`/policies/\${encodeURIComponent(policyName)}/exclusions\`, body)
  }

  getRollout(policyName: string): Promise<WafRolloutState> {
    return this.request<WafRolloutState>('GET', \`/rollouts/\${encodeURIComponent(policyName)}\`)
  }

  advanceRollout(policyName: string, body: Record<string, unknown> = {}): Promise<WafRolloutState> {
    return this.request<WafRolloutState>('POST', \`/rollouts/\${encodeURIComponent(policyName)}/advance\`, body)
  }

  assignRollout(policyName: string, body: WafRolloutAssignment): Promise<WafRolloutState> {
    return this.request<WafRolloutState>('POST', \`/rollouts/\${encodeURIComponent(policyName)}/assign\`, body)
  }

  listRolloutDrift(policyName: string): Promise<WafDriftList> {
    return this.request<WafDriftList>('GET', \`/rollouts/\${encodeURIComponent(policyName)}/drift\`)
  }

  listEvents(query: { limit?: number, cursor?: string, site?: string, action?: string } = {}): Promise<WafEventPage> {
    return this.request<WafEventPage>('GET', '/events', undefined, query)
  }

  createEnrollmentToken(body: WafEnrollmentTokenRequest): Promise<WafEnrollmentToken> {
    return this.request<WafEnrollmentToken>('POST', '/enrollment-tokens', body)
  }

  listCertificatesRotationDue(): Promise<WafRotationDueList> {
    return this.request<WafRotationDueList>('GET', '/certificates/rotation-due')
  }

  listAlerts(): Promise<WafAlertList> {
    return this.request<WafAlertList>('GET', '/alerts')
  }

  getMetrics(): Promise<string> {
    return this.request<string>('GET', '/metrics')
  }
}
`
}

/** Where app/Guardian/waf-api-v1.json came from: the zig-waf commit and file, and its digest. */
export interface WafSpecSource {
  repository: string
  path: string
  commit: string
  sha256: string
}

const UPSTREAM_SPEC = 'src/api-v1.json'

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex')
}

/**
 * What is wrong with the vendored spec: it must match its recorded digest and, when a zig-waf
 * checkout is at hand, be byte for byte zig-waf's spec at the recorded commit.
 */
export function checkSpecSource(specBytes: Uint8Array, source: WafSpecSource): string[] {
  const problems: string[] = []
  if (sha256(specBytes) !== source.sha256)
    problems.push('app/Guardian/waf-api-v1.json does not match the digest in waf-api-v1.source.json. Run `bun scripts/generate-waf-client.ts --sync`.')
  const repo = resolveZigWafRepo()
  if (repo && Buffer.compare(Buffer.from(specBytes), upstreamFileAt(repo, source.commit, source.path)) !== 0)
    problems.push(`app/Guardian/waf-api-v1.json differs from ${source.path} at zig-waf ${source.commit.slice(0, 12)}. Run \`bun scripts/generate-waf-client.ts --sync\`.`)
  return problems
}

if (import.meta.main) {
  const root = path.resolve(import.meta.dir, '..')
  const args = process.argv.slice(2)
  const checkOnly = args.includes('--check')
  const sync = args.includes('--sync')
  const specIdx = args.indexOf('--spec')
  const vendoredSpec = path.join(root, 'app', 'Guardian', 'waf-api-v1.json')
  const sourcePath = path.join(root, 'app', 'Guardian', 'waf-api-v1.source.json')
  const specPath = specIdx >= 0 && args[specIdx + 1]
    ? path.resolve(args[specIdx + 1]!)
    : vendoredSpec
  const outPath = path.join(root, 'app', 'Guardian', 'waf-client.generated.ts')

  // --sync copies zig-waf's spec from a clean checkout and records the commit it came from.
  if (sync) {
    const repo = resolveZigWafRepo()
    if (!repo)
      throw new Error('Unable to locate a zig-waf checkout. Set GUARDIAN_ZIG_WAF=/path/to/zig-waf.')
    const commit = cleanHeadCommit(repo, [UPSTREAM_SPEC])
    const bytes = upstreamFileAt(repo, commit, UPSTREAM_SPEC)
    fs.writeFileSync(vendoredSpec, bytes)
    const source: WafSpecSource = { repository: ZIG_WAF_REPOSITORY, path: UPSTREAM_SPEC, commit, sha256: sha256(bytes) }
    fs.writeFileSync(sourcePath, `${JSON.stringify(source, null, 2)}\n`, 'utf8')
    console.log(`Copied ${UPSTREAM_SPEC} from zig-waf ${commit.slice(0, 12)}.`)
  }

  const specBytes = fs.readFileSync(specPath)
  const spec = JSON.parse(specBytes.toString('utf8')) as OpenApiSpec
  const generated = generateClientSource(spec)

  if (checkOnly) {
    const source = JSON.parse(fs.readFileSync(sourcePath, 'utf8')) as WafSpecSource
    const problems = checkSpecSource(fs.readFileSync(vendoredSpec), source)
    const current = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf8') : ''
    if (current !== generated)
      problems.push('app/Guardian/waf-client.generated.ts is out of date with app/Guardian/waf-api-v1.json. Run `bun scripts/generate-waf-client.ts`.')
    if (problems.length > 0) {
      console.error(problems.join('\n'))
      process.exit(1)
    }
    console.log(`zig-waf OpenAPI v1 contract and generated client are up to date (zig-waf ${source.commit.slice(0, 12)}, upstream=${resolveZigWafRepo() ? 'verified' : 'digest-only'}).`)
    process.exit(0)
  }

  fs.writeFileSync(outPath, generated, 'utf8')
  console.log(`Generated ${outPath} from ${specPath}`)
}
