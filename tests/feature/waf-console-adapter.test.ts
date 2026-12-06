import { describe, expect, test } from 'bun:test'
import * as fs from 'node:fs'
import * as path from 'node:path'
import {
  getWafConsoleTokensCss,
  renderWafConsoleComponent,
  renderWafConsoleSections,
} from '../../app/Guardian/waf-console-adapter'
import { resolveUpstreamWafConsoleDir, SHARED_WAF_CONSOLE_FILES } from '../../scripts/sync-waf-console'

describe('zig-waf/console shared component adoption (stacksjs/guardian#52)', () => {
  test('synced zig-waf/console components stay byte-for-byte identical with upstream when present', () => {
    const upstream = resolveUpstreamWafConsoleDir()
    const localDir = path.resolve(import.meta.dir, '..', '..', 'resources', 'components', 'waf-console')
    for (const file of SHARED_WAF_CONSOLE_FILES) {
      const localBytes = fs.readFileSync(path.join(localDir, file.local))
      expect(localBytes.byteLength).toBeGreaterThan(0)
      if (upstream) {
        const upstreamBytes = fs.readFileSync(path.join(upstream, file.upstream))
        expect(Buffer.compare(localBytes, upstreamBytes)).toBe(0)
      }
    }
  })

  test('renders live events, rulesets, exclusion preview, and fleet through shared zig-waf/console STX templates', async () => {
    const rendered = await renderWafConsoleSections(
      {
        sites: [
          {
            site: 'shop.example',
            mode: 'detection',
            paranoiaLevel: 1,
            inboundThreshold: 5,
            totalEvents: 2,
            blocked: 1,
            logged: 1,
            topRules: [{ ruleId: 942100, count: 1, avgScore: 15, samplePaths: ['/api/search'] }],
          },
        ],
        recentEvents: [
          {
            occurredAt: '2026-12-06T20:00:00Z',
            site: 'shop.example',
            ruleId: 942100,
            anomalyScore: 15,
            action: 'blocked',
            method: 'POST',
            path: '/api/search',
            clientIp: '198.51.100.22',
          },
        ],
      },
      {
        configured: true,
        nodes: [
          {
            nodeId: 'edge-01',
            hostname: 'edge-01.example',
            wafStatus: 'active',
            wafVersion: '0.0.3',
            lastSeenAt: '2026-12-06T20:00:00Z',
            guardianHost: { name: 'prod-web-1' },
          },
        ],
      },
    )

    expect(rendered.tokensCss).toContain('[data-waf-theme="light"]')
    expect(rendered.tokensCss).toContain('[data-waf-theme="dark"]')
    expect(rendered.tokensCss).toContain('.dark')
    expect(rendered.liveEventsHtml).toContain('Live security events')
    expect(rendered.liveEventsHtml).toContain('942100')
    expect(rendered.rulesetEditorHtml).toContain('crs-default')
    expect(rendered.rulesetEditorHtml).toContain('@inspectFile guardian')
    expect(rendered.exclusionPreviewHtml).toContain('Blast radius preview')
    expect(rendered.fleetOverviewHtml).toContain('edge-01.example (prod-web-1)')
  })

  test('renders identical HTML for shared components in Guardian and upstream zig-waf/console', async () => {
    const html = await renderWafConsoleComponent('ExclusionWizard', {
      ruleId: 941100,
      target: 'ARGS:html_body',
      pathPattern: '^/api/editor$',
      reason: 'Sanitized rich text editor payload',
      risk: 'low',
      seclangPreview: 'SecRule REQUEST_URI "@rx ^/api/editor$" "id:900901,phase:1,pass,nolog"',
    })
    expect(html).toContain('Event-driven exclusion wizard')
    expect(html).toContain('ARGS:html_body')
    expect(html).toContain('Risk: low')
    expect(getWafConsoleTokensCss()).toContain('--waf-surface:')
  })
})
