import { beforeAll, describe, expect, it } from 'bun:test'
import { config } from '@stacksjs/config'
import { recordAudit } from '../../app/Guardian/audit'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestCveExposure, ingestFindings, ingestWafEvents } from '../../app/Guardian/ingest'
import { searchFleet } from '../../app/Guardian/search'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('fleet search matches in the database', () => {
  beforeAll(async () => {
    await freshDatabase()
    const hosts = ['Edge_North', 'edgeXnorth', 'edge-south'].map((name) => {
      const enrolled = enrolHost({ token: createEnrolmentToken('search'), name, platform: 'linux', role: 'server' })
      return authenticateHost(enrolled.credential)!
    })
    // The same CVE on every host is one result, not three.
    for (const host of hosts) {
      ingestCveExposure(host, {
        inventoryRun: `search-${host.id}`,
        exposures: [{ package: 'zlib', ecosystem: 'dpkg', installedVersion: '1.2.11', cveId: 'CVE-2026-31337', cvss: 7.1, severity: 'high', kev: false }],
      })
    }
    ingestFindings(hosts[0]!, [{ check: 'ssh.root_login', category: 'access', severity: 'high', title: 'Root login allowed', findingKey: 'ssh-root' }])
    // An old WAF event sits behind a thousand newer ones.
    ingestWafEvents(hosts[2]!, [{ eventId: 'old-needle', occurredAt: '2026-01-01T00:00:00Z', site: 'legacy.example', ruleId: 913377, anomalyScore: 9, action: 'blocked', clientIp: '203.0.113.77', method: 'GET', path: '/old', messages: [] }])
    ingestWafEvents(hosts[2]!, Array.from({ length: 1000 }, (_, i) => ({
      eventId: `filler-${i}`,
      occurredAt: '2026-06-01T00:00:00Z',
      site: 'busy.example',
      ruleId: 920100,
      anomalyScore: 2,
      action: 'logged',
      clientIp: '198.51.100.1',
      method: 'GET',
      path: `/filler/${i}`,
      messages: [],
    })))
    for (let i = 0; i < 12; i++)
      recordAudit({ actor: 'search-test', action: 'host.rotated', targetType: 'host', targetId: String(i), reason: `Rotation drill ${i}` })
  }, 60_000)

  it('takes LIKE wildcards literally and ignores case', () => {
    expect(searchFleet('edge_north').hosts.map(h => h.name)).toEqual(['Edge_North'])
    expect(searchFleet('EDGE').hosts.map(h => h.name)).toEqual(['Edge_North', 'edgeXnorth', 'edge-south'])
    expect(searchFleet('100%').hosts).toEqual([])
  })

  it('finds what it was told to search, wherever it sits in the table', () => {
    expect(searchFleet('913377').wafEvents.map(w => w.site)).toEqual(['legacy.example'])
    expect(searchFleet('203.0.113.77').wafEvents).toHaveLength(1)
    expect(searchFleet('drill 11').auditLogs.map(a => a.targetId)).toEqual(['11'])
    expect(searchFleet('root_login').findings.map(f => f.check)).toEqual(['ssh.root_login'])
  })

  it('returns one result per CVE and package, and caps each group', () => {
    expect(searchFleet('cve-2026-31337').cves).toHaveLength(1)
    expect(searchFleet('rotation drill', 5).auditLogs.map(a => a.targetId)).toEqual(['11', '10', '9', '8', '7'])
    expect(searchFleet('/filler/', 50).wafEvents).toHaveLength(50)
  })
})
