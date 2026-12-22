import { describe, expect, it } from 'bun:test'
import { cveExposuresToCycloneDxVex, detectionsToSarif, findingsToSarif, incidentsToStixBundle, sarifArtifactUri } from '../src/export'

describe('SARIF locations', () => {
  it('are file URIs with every path segment encoded', () => {
    expect(sarifArtifactUri('/var/www/my uploads/50%#off.zip')).toBe('file:///var/www/my%20uploads/50%25%23off.zip')
    expect(sarifArtifactUri('C:\\Users\\a b\\x.exe')).toBe('file:///C:/Users/a%20b/x.exe')
    expect(sarifArtifactUri('relative/a:b.txt')).toBe('relative/a%3Ab.txt')
    // Outside Windows a backslash is part of the file's name.
    expect(sarifArtifactUri('/tmp/a\\b')).toBe('file:///tmp/a%5Cb')
    expect(sarifArtifactUri('/tmp/café.txt')).toBe('file:///tmp/caf%C3%A9.txt')

    const sarif = detectionsToSarif([{ path: '/srv/a b.com', signature: 'Eicar', source: 'zav', severity: 'high', sha256: 'a'.repeat(64), action: 'reported' }])
    expect(sarif.runs[0]!.results[0]!.locations).toEqual([{ physicalLocation: { artifactLocation: { uri: 'file:///srv/a%20b.com' } } }])
  })

  it('point a host finding at its file, or name a check that has none', () => {
    const finding = (findingKey: string) => ({ findingKey, check: findingKey.split(':')[0]!, category: 'config', severity: 'medium' as const, title: 't' })
    const sarif = findingsToSarif([finding('ssh.root_login:/etc/ssh/sshd_config'), finding('ssh.banner')] as never)
    expect(sarif.runs[0]!.results.map(r => r.locations[0])).toEqual([
      { physicalLocation: { artifactLocation: { uri: 'file:///etc/ssh/sshd_config' } } },
      { logicalLocations: [{ fullyQualifiedName: 'ssh.banner', kind: 'resource' }] },
    ])
  })
})

describe('CycloneDX serial numbers', () => {
  const exposure = (pkg: string) => ({ cveId: 'CVE-2026-1', ecosystem: 'npm', package: pkg, installedVersion: '1.0.0', severity: 'high' as const, cvss: 7.5, kev: false })

  it('differ between different BOMs made in the same second, and repeat for the same one', () => {
    const timestamp = '2026-12-20T10:00:00.000Z'
    const a = cveExposuresToCycloneDxVex([exposure('left-pad')], { timestamp })
    const b = cveExposuresToCycloneDxVex([exposure('right-pad')], { timestamp })
    expect(a.serialNumber).not.toBe(b.serialNumber)
    expect(cveExposuresToCycloneDxVex([exposure('left-pad')], { timestamp }).serialNumber).toBe(a.serialNumber)
  })
})

describe('STIX address indicators', () => {
  it('use the object type of the address family, and skip what is no address', () => {
    const bundle = incidentsToStixBundle([{ id: 1, title: 'Scan', severity: 'high', sourceIps: ['203.0.113.7', '2001:db8::1', 'not-an-ip'] }] as never, { timestamp: '2026-12-20T10:00:00.000Z' })
    const patterns = bundle.objects.filter(o => o.type === 'indicator').map(o => o.pattern)
    expect(patterns).toEqual(['[ipv4-addr:value = \'203.0.113.7\']', '[ipv6-addr:value = \'2001:db8::1\']'])
  })

  it('give two different exports made at the same time different bundle ids', () => {
    const timestamp = '2026-12-20T10:00:00.000Z'
    const bundle = (id: number) => incidentsToStixBundle([{ id, title: 'Scan', severity: 'high', sourceIps: ['203.0.113.7'] }] as never, { timestamp }).id
    expect(bundle(1)).not.toBe(bundle(2))
    expect(bundle(1)).toBe(bundle(1))
  })
})
