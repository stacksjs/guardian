import { beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import {
  EICAR_TEST_STRING,
  cveExposuresToCycloneDxVex,
  detectionsToSarif,
  findingsToSarif,
  incidentsToStixBundle,
} from '../../packages/core/src'
import { runAuditCommand, runHostCommand, runScanCommand } from '../../packages/cli/src/commands'
import { createEnrolmentToken, enrolHost, ingestCveExposure, ingestFindings, ingestScans, ingestWafEvents } from '../../app/Guardian/ingest'
import { CRON_FINDING, OPENSSL_FINDING, writeFakeZav, zavHostReport } from '../../packages/core/test/support/fake-zav'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe('SARIF 2.1.0, CycloneDX 1.5 VEX, and STIX 2.1 serializers (#54)', () => {
  it('validates SARIF 2.1.0 output for detections, host findings, and CLI --format sarif', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-sarif-'))
    try {
      const eicarPath = path.join(tmpDir, 'eicar.com')
      fs.writeFileSync(eicarPath, EICAR_TEST_STRING)

      const scanRes = await runScanCommand([eicarPath], { format: 'sarif' }, { dataDir: tmpDir })
      expect(scanRes.exitCode).toBe(2)
      const sarif = JSON.parse(scanRes.humanText)
      expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json')
      expect(sarif.version).toBe('2.1.0')
      expect(Array.isArray(sarif.runs)).toBe(true)
      expect(sarif.runs[0].tool.driver.name).toBe('Guardian')
      expect(sarif.runs[0].tool.driver.rules.length).toBeGreaterThanOrEqual(1)
      expect(sarif.runs[0]!.results.length).toBe(1)
      expect(sarif.runs[0]!.results[0]!.level).toBe('error')
      expect(sarif.runs[0]!.results[0]!.locations[0].physicalLocation.artifactLocation.uri).toContain('eicar.com')

      const zavBinary = writeFakeZav(tmpDir, 'zav', JSON.stringify(zavHostReport({ score: 90, highest: 'medium', exit_code: 12, findings: [CRON_FINDING] })), 12)
      const hostRes = await runHostCommand({ format: 'sarif' }, { dataDir: tmpDir, engineOptions: { zavBinary } })
      const hostSarif = JSON.parse(hostRes.humanText)
      expect(hostSarif.version).toBe('2.1.0')
      expect(hostSarif.runs[0].tool.driver.name).toBe('Guardian Host Audit')
      expect(hostSarif.runs[0]!.results[0]!.ruleId).toBe('guardian/host/persistence.cron')

      // Direct findingsToSarif validation
      const directFindingsSarif = findingsToSarif([{
        findingKey: 'ssh.password_auth:/etc/ssh/sshd_config',
        check: 'ssh.password_auth',
        category: 'hardening',
        severity: 'high',
        title: 'SSH password authentication enabled',
        remediation: 'Set PasswordAuthentication no',
        details: { file: '/etc/ssh/sshd_config' },
      }])
      expect(directFindingsSarif.runs[0]!.results[0]!.ruleId).toBe('guardian/host/ssh.password_auth')
      expect(directFindingsSarif.runs[0]!.results[0]!.level).toBe('error')
      expect(directFindingsSarif.runs[0]!.results[0]!.message.text).toContain('PasswordAuthentication no')
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('validates CycloneDX 1.5 VEX JSON and STIX 2.1 bundle output', async () => {
    const vex = cveExposuresToCycloneDxVex([
      {
        cveId: 'CVE-2026-1001',
        ecosystem: 'dpkg',
        package: 'openssl',
        installedVersion: '3.0.1',
        fixedVersion: '3.0.14',
        severity: 'critical',
        cvss: 9.8,
        kev: true,
        hostName: 'edge-1',
      },
      {
        cveId: 'CVE-2026-1002',
        ecosystem: 'npm',
        package: 'lodash',
        installedVersion: '4.17.20',
        severity: 'medium',
        cvss: 5.3,
        kev: false,
      },
    ])
    expect(vex.$schema).toBe('http://cyclonedx.org/schema/bom-1.5.schema.json')
    expect(vex.bomFormat).toBe('CycloneDX')
    expect(vex.specVersion).toBe('1.5')
    expect(vex.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/)
    expect(vex.components.length).toBe(2)
    expect(vex.components[0]!.purl).toBe('pkg:deb/openssl@3.0.1')
    expect(vex.components[1]!.purl).toBe('pkg:npm/lodash@4.17.20')
    expect(vex.vulnerabilities[0]!.analysis.state).toBe('exploitable')
    expect(vex.vulnerabilities[0]!.recommendation).toContain('3.0.14')
    expect(vex.vulnerabilities[1]!.analysis.state).toBe('in_triage')

    const auditDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-vex-'))
    try {
      const zavBinary = writeFakeZav(auditDir, 'zav', JSON.stringify(zavHostReport({ highest: 'critical', exit_code: 14, findings: [OPENSSL_FINDING] })), 14)
      const auditCliRes = await runAuditCommand({ format: 'cyclonedx' }, { dataDir: auditDir, engineOptions: { zavBinary } })
      const auditVex = JSON.parse(auditCliRes.humanText)
      expect(auditVex.bomFormat).toBe('CycloneDX')
      expect(auditVex.specVersion).toBe('1.5')
      expect(auditVex.components[0].purl).toBe('pkg:deb/openssl@3.0.1')
    }
    finally {
      fs.rmSync(auditDir, { recursive: true, force: true })
    }

    const stix = incidentsToStixBundle([{
      id: 'inc-test-1',
      title: 'Correlated webshell upload on edge-1',
      severity: 'critical',
      hosts: ['edge-1'],
      sharedIps: ['203.0.113.55'],
      sharedHashes: ['a'.repeat(64)],
      firstSeen: '2026-12-06T11:00:00Z',
      lastSeen: '2026-12-06T11:05:00Z',
      summary: 'Webshell upload linked to WAF SQLi probes.',
    }])
    expect(stix.type).toBe('bundle')
    expect(stix.id).toMatch(/^bundle--[0-9a-f-]{36}$/)
    expect(stix.objects.every(o => o.spec_version === '2.1')).toBe(true)
    expect(stix.objects.some(o => o.type === 'identity')).toBe(true)
    expect(stix.objects.some(o => o.type === 'incident')).toBe(true)
    expect(stix.objects.some(o => o.type === 'indicator' && String(o.pattern).includes('ipv4-addr:value'))).toBe(true)
    expect(stix.objects.some(o => o.type === 'indicator' && String(o.pattern).includes('SHA-256'))).toBe(true)
    expect(stix.objects.filter(o => o.type === 'relationship').length).toBe(2)
  })
})

describe.skipIf(onPostgres)('HTTP export endpoints share @guardian/core serializers (#54)', () => {
  let viewer: { id: number }
  let exportHostId = 0

  beforeAll(async () => {
    await freshDatabase()
    viewer = await User.create({ name: 'Export Viewer', email: 'export-viewer@example.test', password: 'password-for-export' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('viewer', guard))
      await createRole('viewer', guard)
    await assignRole(viewer.id, 'viewer', guard)

    const token = createEnrolmentToken('export-host', 2)
    const enrolled = enrolHost({ token, name: 'export-edge-1', platform: 'linux', role: 'server' })
    exportHostId = enrolled.hostId
    const host = Host.find(enrolled.hostId)!
    const ts = new Date().toISOString()

    ingestScans(host, [{
      scanKey: 'export-scan-1',
      target: '/var/www/uploads',
      trigger: 'upload',
      startedAt: ts,
      finishedAt: ts,
      files: 5,
      bytes: 512,
      detections: [{
        path: '/var/www/uploads/shell.php',
        signature: 'Php.Webshell.Test',
        source: 'guardian',
        severity: 'critical',
        sha256: 'b'.repeat(64),
        action: 'quarantined',
        quarantine: { storedAt: '/var/lib/guardian/quarantine/shell.quar', size: 128 },
      }],
    }])
    ingestFindings(host, [{
      findingKey: 'persistence.cron:/etc/cron.d/backdoor',
      check: 'persistence.cron',
      category: 'persistence',
      severity: 'critical',
      title: 'Suspicious cron persistence entry',
    }])
    ingestCveExposure(host, {
      inventoryRun: 'export-inv-1',
      exposures: [{
        cveId: 'CVE-2026-4444',
        ecosystem: 'dpkg',
        package: 'nginx',
        installedVersion: '1.24.0',
        fixedVersion: '1.24.1',
        severity: 'critical',
        cvss: 9.1,
        kev: true,
      }],
    })
    ingestWafEvents(host, [{
      eventId: 'export-waf-1',
      site: 'shop.example',
      ruleId: 933100,
      anomalyScore: 15,
      action: 'blocked',
      clientIp: '198.51.100.77',
      method: 'POST',
      path: '/upload',
      messages: ['PHP upload attack'],
      occurredAt: ts,
    }])
  })

  it('serves SARIF 2.1.0, CycloneDX 1.5 VEX, and STIX 2.1 over /api/operator/*', async () => {
    const sarifRes = await http.get(`/api/operator/detections?format=sarif&hostId=${exportHostId}`, { actingAs: viewer })
    expect(sarifRes.status).toBe(200)
    expect(sarifRes.headers.get('content-type')).toContain('application/sarif+json')
    const sarif = await sarifRes.json() as ReturnType<typeof detectionsToSarif>
    expect(sarif.version).toBe('2.1.0')
    expect(sarif.runs[0]!.results.length).toBe(1)
    expect(sarif.runs[0]!.results[0]!.ruleId).toBe('guardian/guardian/Php.Webshell.Test')

    const vexRes = await http.get('/api/operator/cves?format=cyclonedx&cve=CVE-2026-4444', { actingAs: viewer })
    expect(vexRes.status).toBe(200)
    expect(vexRes.headers.get('content-type')).toContain('application/vnd.cyclonedx+json')
    const vex = await vexRes.json() as ReturnType<typeof cveExposuresToCycloneDxVex>
    expect(vex.bomFormat).toBe('CycloneDX')
    expect(vex.specVersion).toBe('1.5')
    const targetVuln = vex.vulnerabilities.find(v => v.id === 'CVE-2026-4444')
    expect(targetVuln).toBeDefined()
    expect(targetVuln?.analysis.state).toBe('exploitable')

    const stixRes = await http.get('/api/operator/incidents?format=stix', { actingAs: viewer })
    expect(stixRes.status).toBe(200)
    expect(stixRes.headers.get('content-type')).toContain('application/stix+json')
    const stix = await stixRes.json() as ReturnType<typeof incidentsToStixBundle>
    expect(stix.type).toBe('bundle')
    expect(stix.objects.some(o => o.type === 'incident')).toBe(true)
    expect(stix.objects.some(o => o.type === 'indicator' && String(o.pattern).includes('198.51.100.77'))).toBe(true)
  })

  it('keeps every operator response out of browser and proxy caches, exports and errors included', async () => {
    for (const url of [
      '/api/operator/overview',
      '/api/operator/detections?format=csv',
      `/api/operator/detections?format=sarif&hostId=${exportHostId}`,
      '/api/operator/cves?format=cyclonedx',
      '/api/operator/incidents?format=stix',
      '/api/operator/reports/posture?format=markdown',
      '/api/operator/metrics',
      '/api/operator/hosts/999999',
    ]) {
      const res = await http.get(url, { actingAs: viewer })
      expect({ url, cacheControl: res.headers.get('cache-control'), nosniff: res.headers.get('x-content-type-options') }).toEqual({ url, cacheControl: 'no-store', nosniff: 'nosniff' })
    }
  })
})
