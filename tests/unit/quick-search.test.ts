import { describe, expect, it } from 'bun:test'
import { quickSearchHits } from '../../resources/functions/quick-search'

describe('the sidebar quick search', () => {
  it('links every hit to its page, findings and audit entries included, in group order', () => {
    const hits = quickSearchHits({
      totalHits: 6,
      hosts: [{ name: 'web-1', href: '/dashboard/hosts?host=1' }],
      detections: [{ signature: 'Eicar', path: '/srv/a', href: '/dashboard/detections?id=4' }],
      cves: [{ cveId: 'CVE-2026-1', package: 'openssl', href: '/dashboard/vulnerabilities?cve=CVE-2026-1' }],
      findings: [{ title: 'SSH allows passwords', href: '/dashboard/hosts?host=1#finding-9' }],
      wafEvents: [{ method: 'GET', path: '/.env', site: 'shop.example', href: '/dashboard/waf?site=shop.example' }],
      auditLogs: [{ action: 'host.revoked', actor: 'ops@example.com', href: '/dashboard/settings#audit-log' }],
    })
    expect(hits).toEqual([
      { kind: 'Host', text: 'web-1', href: '/dashboard/hosts?host=1' },
      { kind: 'Detection', text: 'Eicar at /srv/a', href: '/dashboard/detections?id=4' },
      { kind: 'CVE', text: 'CVE-2026-1 in openssl', href: '/dashboard/vulnerabilities?cve=CVE-2026-1' },
      { kind: 'Finding', text: 'SSH allows passwords', href: '/dashboard/hosts?host=1#finding-9' },
      { kind: 'WAF', text: 'GET /.env on shop.example', href: '/dashboard/waf?site=shop.example' },
      { kind: 'Audit', text: 'host.revoked by ops@example.com', href: '/dashboard/settings#audit-log' },
    ])
  })

  it('has nothing to show before a search, and skips what it cannot link', () => {
    expect(quickSearchHits(null)).toEqual([])
    expect(quickSearchHits({ hosts: [{ name: 'no-link' }, null], detections: 'oops' })).toEqual([])
  })
})
