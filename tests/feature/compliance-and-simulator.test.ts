import { beforeAll, describe, expect, it } from 'bun:test'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { createEnrolmentToken, enrolHost, ingestCveExposure, ingestFindings } from '../../app/Guardian/ingest'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe.skipIf(onPostgres)('compliance posture reports and policy dry-run simulator (#62)', () => {
  let viewer: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    viewer = await User.create({ name: 'Comp Viewer', email: 'comp-viewer@example.test', password: 'password-for-comp' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('viewer', guard))
      await createRole('viewer', guard)
    await assignRole(viewer.id, 'viewer', guard)

    const token = createEnrolmentToken('comp-host', 2)
    const enrolled = enrolHost({ token, name: 'comp-edge-1', platform: 'linux', role: 'server' })
    const host = Host.find(enrolled.hostId)!

    ingestCveExposure(host, {
      inventoryRun: 'comp-inv-1',
      exposures: [{
        cveId: 'CVE-2025-8888',
        ecosystem: 'dpkg',
        package: 'openssl',
        installedVersion: '3.0.1',
        fixedVersion: '3.0.15',
        severity: 'critical',
        cvss: 9.8,
        kev: true,
        kevDueDate: '2025-01-15',
      }],
    })
    ingestFindings(host, [{
      findingKey: 'ssh.root_login:/etc/ssh/sshd_config',
      check: 'ssh.root_login',
      category: 'hardening',
      severity: 'critical',
      title: 'SSH root login permitted',
    }])
  })

  it('serves structured JSON and Markdown executive posture reports with overdue KEV visibility', async () => {
    const jsonRes = await http.get('/api/operator/reports/posture', { actingAs: viewer })
    expect(jsonRes.status).toBe(200)
    const report = await jsonRes.json() as {
      fleetScore: number
      hosts: { total: number, active: number }
      vulnerabilities: { kevCount: number, overdueKevCount: number, overdueKevs: Array<{ cveId: string }> }
      findings: { openCritical: number }
    }
    expect(report.hosts.total).toBeGreaterThanOrEqual(1)
    expect(report.vulnerabilities.kevCount).toBeGreaterThanOrEqual(1)
    expect(report.vulnerabilities.overdueKevCount).toBeGreaterThanOrEqual(1)
    expect(report.vulnerabilities.overdueKevs.some(k => k.cveId === 'CVE-2025-8888')).toBe(true)
    expect(report.findings.openCritical).toBeGreaterThanOrEqual(1)

    const mdRes = await http.get('/api/operator/reports/posture?format=markdown', { actingAs: viewer })
    expect(mdRes.status).toBe(200)
    expect(mdRes.headers.get('content-type')).toContain('text/markdown')
    const md = await mdRes.text()
    expect(md).toContain('# Guardian Security Posture Report')
    expect(md).toContain('CVE-2025-8888')
    expect(md).not.toContain('\u2014')
  })

  it('simulates candidate policy exclusions, file size limits, and active vs expired suppressions', async () => {
    const res = await http.post('/api/operator/policies/simulate', {
      actingAs: viewer,
      body: {
        candidate: {
          name: 'Strict Production',
          failClosed: true,
          exclusions: ['/var/cache/**', '*.log'],
          limits: { maxFileSize: 1024 * 1024 },
          suppressions: [
            { findingKey: 'ssh.banner', reason: 'Internal bastion', expiresAt: '2099-01-01T00:00:00Z' },
            { findingKey: 'ssh.old_cipher', reason: 'Legacy migration', expiresAt: '2020-01-01T00:00:00Z' },
          ],
        },
        paths: [
          { path: '/var/www/uploads/invoice.pdf', sizeBytes: 4096 },
          { path: '/var/cache/nginx/temp.bin', sizeBytes: 100 },
          { path: '/var/www/uploads/backup.tar', sizeBytes: 5 * 1024 * 1024 },
        ],
        findingKeys: ['ssh.banner', 'ssh.old_cipher', 'ssh.root_login'],
      },
    })
    expect(res.status).toBe(200)
    const sim = await res.json() as {
      policyName: string
      pathResults: Array<{ path: string, decision: string, excluded: boolean, exceedsMaxSize: boolean }>
      findingResults: Array<{ findingKey: string, suppressed: boolean, expired: boolean }>
    }
    expect(sim.policyName).toBe('Strict Production')
    expect(sim.pathResults[0]?.decision).toBe('scan')
    expect(sim.pathResults[1]?.decision).toBe('skip_excluded')
    expect(sim.pathResults[2]?.decision).toBe('skip_too_large')
    expect(sim.findingResults.find(f => f.findingKey === 'ssh.banner')?.suppressed).toBe(true)
    expect(sim.findingResults.find(f => f.findingKey === 'ssh.old_cipher')?.suppressed).toBe(false)
    expect(sim.findingResults.find(f => f.findingKey === 'ssh.old_cipher')?.expired).toBe(true)
    expect(sim.findingResults.find(f => f.findingKey === 'ssh.root_login')?.suppressed).toBe(false)
  })
})
