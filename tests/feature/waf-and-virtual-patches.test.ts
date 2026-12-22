import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { utcIso } from '../../packages/core/src/time'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { listAuditLogs } from '../../app/Guardian/audit'
import { getWafOverview } from '../../app/Guardian/operator/waf'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestCveExposure, ingestWafEvents } from '../../app/Guardian/ingest'
import { approveVirtualPatch, listVirtualPatches, proposeVirtualPatchesForHost, rollbackVirtualPatch } from '../../app/Guardian/virtual-patch'
import {
  addSiteExclusion,
  escapeSecLang,
  evaluateGraduationChecklist,
  getOrCreateSiteGraduation,
  graduateSiteToBlocking,
  isEventExcluded,
  isSafePattern,
  renderExclusionConfigPatch,
  renderWafConfig,
  rollbackSiteToDetection,
  siteGraduation,
  updateSiteGraduationChecks,
  validateExclusion,
} from '../../app/Guardian/waf-enforcement'
import { createFederatedWafClient, listFederatedNodes } from '../../app/Guardian/waf-federation'
import { type OpenApiSpec, generateClientSource, validateContract } from '../../scripts/generate-waf-client'
import { freshDatabase } from '../support/database'

describe('federated zig-waf client contract and E2E (P10.15)', () => {
  let spec: OpenApiSpec
  // Unset when the setup failed before starting it; that failure is the one to report.
  let server: ReturnType<typeof Bun.serve> | undefined
  let controllerUrl: string
  let hostNodeId: string
  const publishedPolicies: Array<{ name: string, version: number, content: string }> = []
  const assignments: Array<{ name: string, version: number, nodeIds: string[] }> = []
  // The controller's latest version per policy; publishing anything but the next one conflicts.
  const latestVersions = new Map<string, number>([['site-shop-example', 3]])

  beforeAll(async () => {
    await freshDatabase()
    spec = JSON.parse(fs.readFileSync(path.resolve(import.meta.dir, '../../app/Guardian/waf-api-v1.json'), 'utf8')) as OpenApiSpec

    const token = createEnrolmentToken('waf-fed-test', 1)
    const enrolled = enrolHost({
      token,
      name: 'waf-fed-edge-1',
      platform: 'linux',
      role: 'server',
      nodeId: 'node-waf-fed-001',
    })
    hostNodeId = enrolled.nodeId

    server = Bun.serve({
      port: 0,
      async fetch(req) {
        const url = new URL(req.url)
        if (url.pathname === '/api/v1/health')
          return Response.json({ status: 'ok' })
        if (url.pathname === '/api/v1/nodes') {
          return Response.json({
            nodes: [
              { node_id: hostNodeId, hostname: 'waf-fed-edge-1', status: 'healthy', version: '0.2.0', last_seen_at: '2026-12-06T08:00:00Z' },
              { node_id: 'node-unlinked-99', hostname: 'orphan-edge', status: 'degraded', version: '0.2.0', last_seen_at: '2026-12-06T07:55:00Z' },
            ],
          })
        }
        if (url.pathname === '/api/v1/policies' && req.method === 'GET') {
          return Response.json({
            policies: [...latestVersions].map(([name, latest]) => ({ name, latest_version: latest })),
          })
        }
        if (url.pathname === '/api/v1/policies' && req.method === 'POST') {
          // PolicyPublication: exactly name, an integer version, and the SecLang content.
          const body = await req.json() as Record<string, unknown>
          const keys = Object.keys(body).sort().join(',')
          if (keys !== 'content,name,version' || typeof body.name !== 'string' || typeof body.content !== 'string' || !Number.isInteger(body.version))
            return Response.json({ error: `not a PolicyPublication: ${keys}` }, { status: 422 })
          if (body.version !== (latestVersions.get(body.name) ?? 0) + 1)
            return Response.json({ error: 'version exists or skips' }, { status: 409 })
          latestVersions.set(body.name, body.version as number)
          publishedPolicies.push({ name: body.name, version: body.version as number, content: body.content })
          return Response.json({ name: body.name, version: body.version, content: body.content })
        }
        if (url.pathname.startsWith('/api/v1/rollouts/') && url.pathname.endsWith('/assign') && req.method === 'POST') {
          const name = decodeURIComponent(url.pathname.split('/')[4] ?? '')
          const body = await req.json() as { version: number, node_ids: string[] }
          assignments.push({ name, version: body.version, nodeIds: body.node_ids })
          return Response.json({ name, version: body.version, assigned: body.node_ids.length, healthy: true, unconfirmed: 0, unresponsive: 0 })
        }
        if (url.pathname.startsWith('/api/v1/rollouts/') && url.pathname.endsWith('/drift'))
          return Response.json({ count: 0, drifted: [] })
        if (url.pathname === '/api/v1/certificates/rotation-due')
          return Response.json({ node_ids: [hostNodeId], within_seconds: 86400 })
        return Response.json({ error: 'Not found' }, { status: 404 })
      },
    })
    controllerUrl = `http://127.0.0.1:${server.port}`
  }, 60_000)

  afterAll(() => {
    server?.stop(true)
  })

  it('validates the pinned OpenAPI contract and fails when a used field is removed', () => {
    expect(validateContract(spec)).toEqual([])

    const broken: OpenApiSpec = structuredClone(spec)
    delete broken.components!.schemas!.Node!.properties!.node_id
    const errors = validateContract(broken)
    expect(errors.some(e => e.includes('node_id'))).toBe(true)
    expect(() => generateClientSource(broken)).toThrow(/OpenAPI contract check failed/)
  })

  it('maps zig-waf nodes onto enrolled Guardian hosts and queries controller endpoints end to end', async () => {
    const res = await listFederatedNodes({ baseUrl: controllerUrl, token: 'ops-token' })
    expect(res.configured).toBe(true)
    expect(res.nodes.length).toBe(2)

    const linked = res.nodes.find(n => n.nodeId === hostNodeId)!
    expect(linked.guardianHost?.name).toBe('waf-fed-edge-1')
    expect(res.nodes.find(n => n.nodeId === 'node-unlinked-99')?.guardianHost).toBeNull()

    // The generated client reaches the controller's other endpoints through the same settings.
    const client = (await createFederatedWafClient({ baseUrl: controllerUrl, token: 'ops-token' }))!
    expect((await client.listPolicies()).policies?.[0]?.name).toBe('site-shop-example')
    expect((await client.listRolloutDrift('site-shop-example')).count).toBe(0)
    expect((await client.listCertificatesRotationDue()).node_ids).toContain(hostNodeId)
  })

  it('proposes, rolls out, and rolls back a CVE virtual patch against the local zig-waf controller (P10.09)', async () => {
    const host = Host.where('node_id', hostNodeId).first()!
    ingestWafEvents(host, [{
      eventId: 'vpatch-seed-evt-1',
      occurredAt: '2026-12-06T08:00:00Z',
      site: 'shop.example',
      ruleId: 942100,
      anomalyScore: 5,
      action: 'logged',
      clientIp: '198.51.100.20',
      method: 'GET',
      path: '/checkout',
      messages: ['SQLi probe'],
    }])
    ingestCveExposure(host, {
      inventoryRun: 'run-vpatch-1',
      exposures: [{
        package: 'nginx',
        ecosystem: 'dpkg',
        installedVersion: '1.24.0-1',
        fixedVersion: '1.24.0-2',
        cveId: 'CVE-2026-12345',
        cvss: 9.8,
        severity: 'critical',
        kev: true,
        kevDueDate: '2026-12-20',
      }],
    })

    const controller = { baseUrl: controllerUrl, token: 'ops-token' }
    // No controller, no rollout: approving would otherwise record a patch nothing enforces.
    const unconfigured = proposeVirtualPatchesForHost(host.id as number)
    await expect(approveVirtualPatch(unconfigured[0]!.id, 'ops@example.com', 'No controller')).rejects.toThrow(/No zig-waf controller/)

    // A second web-facing CVE on the same site gets its own rule id.
    ingestCveExposure(host, {
      inventoryRun: 'run-vpatch-2',
      exposures: [
        { package: 'nginx', ecosystem: 'dpkg', installedVersion: '1.24.0-1', fixedVersion: '1.24.0-2', cveId: 'CVE-2026-12345', cvss: 9.8, severity: 'critical', kev: true },
        { package: 'httpd', ecosystem: 'dpkg', installedVersion: '2.4.57', cveId: 'CVE-2026-23456', cvss: 9.1, severity: 'critical', kev: false },
      ],
    })
    const proposals = proposeVirtualPatchesForHost(host.id as number)
    expect(proposals.length).toBe(2)
    expect(proposals.every(p => p.status === 'proposed' && p.mode === 'detection')).toBe(true)
    const [first, second] = proposals
    expect(first!.ruleId).not.toBe(second!.ruleId)
    for (const p of proposals)
      expect(p.secRule).toContain(`"id:${p.ruleId},`)

    // The audit log keeps the operator's own reason, so there is no rollout without one.
    const publishedBefore = publishedPolicies.length
    for (const blank of [undefined, '', '   '])
      await expect(approveVirtualPatch(first!.id, 'ops@example.com', blank, controller)).rejects.toThrow('A reason is required to roll out a virtual patch.')
    expect(publishedPolicies.length).toBe(publishedBefore)

    const rolled = await approveVirtualPatch(first!.id, 'ops@example.com', '  Mitigate KEV until upgrade ', controller)
    expect(rolled.status).toBe('rolled_out')
    expect(rolled.approvedBy).toBe('ops@example.com')
    expect(rolled.policyVersion).toBe('1')
    expect(rolled.policyName).toMatch(/^site-shop-example-[0-9a-f]{12}$/)
    const both = await approveVirtualPatch(second!.id, 'ops@example.com', 'Mitigate httpd too', controller)
    expect(both.policyVersion).toBe('2')
    // The site's policy holds both patches, so the second did not replace the first.
    const v2 = publishedPolicies.find(p => p.name === rolled.policyName && p.version === 2)!
    expect(v2.content).toContain(`id:${first!.ruleId},`)
    expect(v2.content).toContain(`id:${second!.ruleId},`)
    expect(assignments.at(-1)).toEqual({ name: rolled.policyName, version: 2, nodeIds: [hostNodeId] })

    await expect(rollbackVirtualPatch(rolled.id, 'ops@example.com', ' ', controller)).rejects.toThrow('A reason is required to roll back a virtual patch.')
    const reverted = await rollbackVirtualPatch(rolled.id, 'ops@example.com', 'Package upgraded to 1.24.0-2', controller)
    expect(reverted.status).toBe('rolled_back')
    expect(reverted.rolledBackBy).toBe('ops@example.com')
    const v3 = publishedPolicies.find(p => p.name === rolled.policyName && p.version === 3)!
    expect(v3.content).not.toContain(`id:${first!.ruleId},`)
    expect(v3.content).toContain(`id:${second!.ruleId},`)
    expect(assignments.at(-1)?.version).toBe(3)

    const reasons = listAuditLogs({ targetType: 'virtual_patch', limit: 20 })
      .filter(a => a.targetId === String(rolled.id))
      .map(a => [a.action, a.reason])
    expect(reasons).toContainEqual(['virtual_patch.rolled_out', 'Mitigate KEV until upgrade'])
    expect(reasons).toContainEqual(['virtual_patch.rolled_back', 'Package upgraded to 1.24.0-2'])

    await expect(rollbackVirtualPatch(rolled.id, 'ops@example.com', 'Again', controller)).rejects.toThrow(/not rolled out/)
    await expect(approveVirtualPatch(rolled.id, 'ops@example.com', 'Back on', controller)).rejects.toThrow(/cannot be rolled out/)
  })

  it('keeps two sites whose names look alike in their own policies, and repairs patches an older Guardian stored', async () => {
    const host = Host.where('node_id', hostNodeId).first()!
    const controller = { baseUrl: controllerUrl, token: 'ops-token' }
    const now = new Date().toISOString()
    const older = (site: string, cveId: string, status: 'proposed' | 'rolled_out', ruleId: number, policyVersion: string | null) => {
      const uuid = crypto.randomUUID()
      // Every rule carried id 108100, whatever the row said, and both sites one policy name.
      db.insertInto('virtual_patches').values({ host_id: host.id as number, cve_id: cveId, package_name: 'nginx', site, policy_name: 'site-a-b-example', policy_version: policyVersion, rule_kind: 'custom_secrule', rule_id: ruleId, sec_rule: `SecRule ARGS "@rx x" "id:108100,phase:2,pass,log,msg:'${cveId}'"`, mode: 'detection', status, reason: 'older', uuid, created_at: now, updated_at: now }).execute()
      return Number((db.selectFrom('virtual_patches').select(['id']).where('uuid', '=', uuid).first() as { id: number }).id)
    }
    latestVersions.set('site-a-b-example', 2)
    older('a.b.example', 'CVE-2026-1', 'rolled_out', 920270, '1')
    const dashed = older('a-b.example', 'CVE-2026-2', 'rolled_out', 920270, '2')
    const second = older('a.b.example', 'CVE-2026-3', 'proposed', 920270, null)
    const third = older('a-b.example', 'CVE-2026-4', 'proposed', 108100, null)

    // The site that had the name first keeps it, with one rule id per patch.
    const kept = await approveVirtualPatch(second, 'ops@example.com', 'Second patch', controller)
    expect(kept).toMatchObject({ policyName: 'site-a-b-example', policyVersion: '3' })
    const bundle = publishedPolicies.at(-1)!.content
    expect([...bundle.matchAll(/"id:(\d+),/g)].map(m => m[1])).toEqual(['108100', '108101'])
    expect(bundle).toContain('CVE-2026-1')
    expect(kept.secRule).toContain(`"id:${kept.ruleId},`)

    // The other site moves to a policy of its own, taking its patches with it.
    const moved = await approveVirtualPatch(third, 'ops@example.com', 'Third patch', controller)
    expect(moved.policyName).toMatch(/^site-a-b-example-[0-9a-f]{12}$/)
    expect(moved.policyVersion).toBe('1')
    expect(publishedPolicies.at(-1)!.content).toContain('CVE-2026-2')
    expect(publishedPolicies.at(-1)!.content).not.toContain('CVE-2026-1')
    expect(listVirtualPatches().find(p => p.id === dashed)!.policyName).toBe(moved.policyName)
    expect(moved.policyName.length).toBeLessThanOrEqual(120)
  })
})

describe('WAF detection-to-enforcement workflow (P10.11)', () => {
  let firstEventRecordedAt = ''

  beforeAll(async () => {
    await freshDatabase()
    const host = authenticateHost(enrolHost({ token: createEnrolmentToken('workflow'), name: 'waf-workflow-edge', platform: 'linux', role: 'server' }).credential)!
    ingestWafEvents(host, [{ eventId: 'checkout-1', occurredAt: new Date().toISOString(), site: 'checkout.example', ruleId: 941100, anomalyScore: 5, action: 'logged', clientIp: '198.51.100.20', method: 'POST', path: '/api/editor/save', messages: [] }])
    ingestWafEvents(host, [{ eventId: 'checkout-2', occurredAt: new Date().toISOString(), site: 'checkout.example', ruleId: 941100, anomalyScore: 5, action: 'logged', clientIp: '198.51.100.21', method: 'POST', path: '/api/editor/save', messages: [] }])
    firstEventRecordedAt = utcIso((db.selectFrom('waf_events').select(['created_at']).where('event_id', '=', 'checkout-1').first() as { created_at: unknown }).created_at)!
  })

  it('reads a site\'s graduation without saving it, and saves one only for a site it has seen', () => {
    const viewed = getWafOverview({ site: 'checkout.example' })
    expect(viewed.sites.map(s => s.mode)).toEqual(['detection'])
    getWafOverview()
    expect(Number(db.selectFrom('waf_graduations').count())).toBe(0)
    // The detection clock runs from the site's first recorded event, not from when it was viewed.
    expect(siteGraduation('checkout.example')).toMatchObject({ id: 0, mode: 'detection', detectionStartedAt: firstEventRecordedAt })
    expect(() => getOrCreateSiteGraduation('never-seen.example')).toThrow('No WAF events have been recorded for site never-seen.example.')
    expect(() => addSiteExclusion('never-seen.example', { ruleId: 942100, reason: 'nothing to exclude' }, 'ops@example.com')).toThrow('No WAF events')
    expect(Number(db.selectFrom('waf_graduations').count())).toBe(0)
  })

  it('rejects unsafe regexes and escapes SecLang injection attempts', () => {
    expect(isSafePattern('^/api/webhook$')).toBe(true)
    expect(isSafePattern('(a+)+$')).toBe(false)
    expect(isSafePattern('[unclosed')).toBe(false)
    expect(escapeSecLang('bad "quote"\nSecRuleEngine Off')).toBe('bad \\"quote\\" SecRuleEngine Off')

    const bad = validateExclusion({ ruleId: 942100, pathPattern: '(a+)+$', reason: 'ReDoS test' })
    expect(bad.valid).toBe(false)
    const noReason = validateExclusion({ ruleId: 942100, reason: '' })
    expect(noReason.valid).toBe(false)
  })

  it('generates reviewed exclusion configs, eliminates false-positive matches, and gates blocking graduation', () => {
    const site = 'checkout.example'
    const initial = getOrCreateSiteGraduation(site)
    expect(initial.mode).toBe('detection')
    expect(initial.id).toBeGreaterThan(0)
    expect(initial.detectionStartedAt).toBe(firstEventRecordedAt)
    expect(getOrCreateSiteGraduation(site).id).toBe(initial.id)

    // False positive on /api/editor triggered rule 941100
    expect(isEventExcluded(941100, '/api/editor/save', initial.exclusions)).toBe(false)

    const { record, patch } = addSiteExclusion(site, {
      ruleId: 941100,
      pathPattern: '^/api/editor/',
      reason: 'Rich HTML editor posts legitimate markup',
    }, 'ops@example.com')

    expect(patch.securityTsSnippet).toContain('ruleId: 941100')
    expect(patch.seclangPreview).toContain('ctl:ruleRemoveById=941100')
    expect(isEventExcluded(941100, '/api/editor/save', record.exclusions)).toBe(true)
    expect(isEventExcluded(941100, '/api/other', record.exclusions)).toBe(false)

    const rendered = renderWafConfig({ mode: 'detection', exclusions: record.exclusions })
    expect(rendered.config).toContain('SecRuleEngine DetectionOnly')
    expect(rendered.config).toContain('ctl:ruleRemoveById=941100')

    // Graduation is refused until ALL 4 checklist gates pass
    expect(() => graduateSiteToBlocking(site, 'ops@example.com', 'Trying early')).toThrow(/not eligible/)

    const ready = updateSiteGraduationChecks(site, {
      crsGatesPassed: true,
      fpRate: 0.002,
      exclusionsReviewed: true,
    }, 'ops@example.com')
    // Every gate but time passes; the operator can neither lower the bar nor set the clock back.
    expect(evaluateGraduationChecklist(ready).eligible).toBe(false)
    expect(() => updateSiteGraduationChecks(site, { minDetectionDays: 0 }, 'ops@example.com')).toThrow(/minDetectionDays/)
    expect(() => updateSiteGraduationChecks(site, { maxFpRate: 1 }, 'ops@example.com')).toThrow(/stricter bar/)
    expect(() => updateSiteGraduationChecks(site, { detectionStartedAt: '2020-01-01T00:00:00Z' } as never, 'ops@example.com')).toThrow(/detection clock/)
    // A row saved with looser values before the floor existed is still held to it.
    db.updateTable('waf_graduations').set({ min_detection_days: 0, max_fp_rate: 1 }).where('site', '=', site).execute()
    expect(evaluateGraduationChecklist(getOrCreateSiteGraduation(site)).items.find(i => i.id === 'detection_days')!.passed).toBe(false)
    expect(updateSiteGraduationChecks(site, { minDetectionDays: 14 }, 'ops@example.com').minDetectionDays).toBe(14)
    updateSiteGraduationChecks(site, { minDetectionDays: 7, maxFpRate: 0.01 }, 'ops@example.com')

    const tenDaysOn = Date.now() + 10 * 86_400_000
    expect(evaluateGraduationChecklist(getOrCreateSiteGraduation(site), tenDaysOn).eligible).toBe(true)
    const blocking = graduateSiteToBlocking(site, 'ops@example.com', '10 clean days in detection', tenDaysOn)
    expect(blocking.mode).toBe('blocking')
    expect(blocking.graduatedBy).toBe('ops@example.com')
    expect(() => graduateSiteToBlocking(site, 'ops@example.com', 'again', tenDaysOn)).toThrow(/already in blocking/)

    const rolledBack = rollbackSiteToDetection(site, 'ops@example.com', 'Investigating checkout spike', tenDaysOn)
    expect(rolledBack.mode).toBe('detection')
    expect(rolledBack.rollbackReason).toBe('Investigating checkout spike')
    expect(rolledBack.graduatedAt).toBeNull()
    // The waiting period starts over: blocking again needs another full week in detection.
    expect(() => graduateSiteToBlocking(site, 'ops@example.com', 'Straight back', tenDaysOn + 86_400_000)).toThrow(/not eligible/)
    expect(() => rollbackSiteToDetection(site, 'ops@example.com', 'Twice over')).toThrow(/not in blocking/)

    const audits = listAuditLogs({ targetType: 'waf_site', limit: 20 })
    expect(audits.some(a => a.action === 'waf.graduated_to_blocking')).toBe(true)
    expect(audits.some(a => a.action === 'waf.rolled_back_to_detection')).toBe(true)
  })
})

describe('the configuration pull request for a site', () => {
  it('names the site as it is, and quotes one stored before sites were checked', () => {
    const plain = renderExclusionConfigPatch({ site: 'shop.example.test', mode: 'detection', paranoiaLevel: 1, exclusions: [] })
    expect(plain.prTitle).toBe('chore(waf): update rule exclusions for shop.example.test')
    expect(plain.securityTsSnippet.split('\n')[0]).toBe('// config/security.ts (waf section for shop.example.test)')

    const legacy = renderExclusionConfigPatch({ site: 'shop\nwaf: { mode: \'off\' },', mode: 'detection', paranoiaLevel: 1, exclusions: [] })
    expect(legacy.prTitle).not.toContain('\n')
    expect(legacy.prBody.split('\n')[0]).toContain('"shop\\nwaf: { mode: \'off\' },"')
    expect(legacy.securityTsSnippet.split('\n')[0]).toBe('// config/security.ts (waf section for "shop\\nwaf: { mode: \'off\' },")')
    expect(legacy.securityTsSnippet.split('\n')[1]).toBe('waf: {')
  })
})
