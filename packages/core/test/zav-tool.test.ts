import { afterAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { EngineClient, ZavToolError, cveAuditReportFromZav, packageEcosystem, readZavReport, runZav, zavFindingKey } from '../src/index'
import { CRON_FINDING, OPENSSL_FINDING, writeFakeZav, zavHostReport } from './support/fake-zav'

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-zav-tool-'))
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

function fakeZav(name: string, stdout: string, code: number, stderr = ''): string {
  return writeFakeZav(dir, name, stdout, code, stderr)
}

function hostReport(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return zavHostReport({
    score: 77,
    label: 'good',
    highest: 'critical',
    exit_code: 14,
    findings: [CRON_FINDING, OPENSSL_FINDING],
    disabled: [{ check: 'process.miners', reason: 'turned off in /etc/zav/host.json' }],
    coverage: [{ check: 'linux.kernel_modules', reason: 'skipped: needs root' }],
    ...overrides,
  })
}

describe('running zav', () => {
  it('kills zav and everything it started when the deadline passes', async () => {
    const pidFile = path.join(dir, 'child.pid')
    const script = path.join(dir, 'hangs')
    fs.writeFileSync(script, `#!/bin/sh\nsleep 30 &\necho $! > '${pidFile}'\nsleep 30\n`, { mode: 0o755 })

    const error = await runZav([script, 'host'], { timeoutMs: 300 }).catch(e => e)
    expect(error).toBeInstanceOf(ZavToolError)
    expect(error.failure).toBe('timeout')

    const child = Number(fs.readFileSync(pidFile, 'utf8'))
    await Bun.sleep(100)
    expect(() => process.kill(child, 0)).toThrow()
  })

  it('runs zav with the environment it is given, and only that', async () => {
    const script = path.join(dir, 'prints-env')
    fs.writeFileSync(script, '#!/bin/sh\nenv\n', { mode: 0o755 })
    const { stdout } = await runZav([script], { env: { PATH: '/usr/bin:/bin', ZAV_TEST_ONLY: 'given' } })
    expect(stdout.trim().split('\n').filter(line => !line.startsWith('PWD=') && !line.startsWith('SHLVL=') && !line.startsWith('_=')).sort()).toEqual(['PATH=/usr/bin:/bin', 'ZAV_TEST_ONLY=given'])
  })

  it('says when zav is not installed', async () => {
    const error = await runZav([path.join(dir, 'no-such-zav'), 'host']).catch(e => e)
    expect(error).toBeInstanceOf(ZavToolError)
    expect(error.failure).toBe('missing')
    expect(error.message).toContain('GUARDIAN_ZAV_BIN')
  })

  it('treats an error exit as a failure, with zav\'s own reason', () => {
    expect(() => readZavReport({ exitCode: 2, stdout: '', stderr: 'zav: host checks support Linux and macOS\n' }, 'host'))
      .toThrow('zav host failed: zav: host checks support Linux and macOS')
  })

  it('refuses output that is not a zav host report', () => {
    for (const stdout of ['not json', '{}', JSON.stringify(hostReport({ schema: 'zav.host.report/9' })), JSON.stringify(hostReport({ score: 'high' }))])
      expect(() => readZavReport({ exitCode: 0, stdout, stderr: '' }, 'host')).toThrow(ZavToolError)
  })
})

describe('reading zav reports', () => {
  it('maps host findings with stable keys and keeps what was skipped', async () => {
    const engine = new EngineClient({ zavBinary: fakeZav('zav-host', JSON.stringify(hostReport()), 14) })
    const report = await engine.runHostChecks()
    expect(report.platform).toBe('linux')
    expect(report.score).toBe(77)
    expect(report.findings[0]).toMatchObject({
      findingKey: 'persistence.cron:/etc/cron.d/updater',
      check: 'persistence.cron',
      category: 'persistence',
      severity: 'medium',
      details: { description: 'A cron entry pipes a download into a shell.', subject: '/etc/cron.d/updater' },
    })
    expect(report.skippedChecks).toEqual([
      { check: 'linux.kernel_modules', reason: 'skipped: needs root' },
      { check: 'process.miners', reason: 'disabled: turned off in /etc/zav/host.json' },
    ])
  })

  it('names the checks that ran to the end and the findings held back on the host', async () => {
    const engine = new EngineClient({
      zavBinary: fakeZav('zav-coverage', JSON.stringify(hostReport({
        checks: ['persistence.cron', 'process.tmp_exec', 'ssh.config'],
        coverage: [{ check: 'process.tmp_exec', reason: 'check failed: AccessDenied' }],
        suppressed: [
          { check: 'ssh.config', severity: 'medium', title: 'Password login allowed', subject: '/etc/ssh/sshd_config', reason: 'accepted risk' },
          { check: 'ssh.config', severity: 'low', title: 'Banner missing', reason: 'cosmetic' },
        ],
      })), 14),
    })
    const report = await engine.runHostChecks()
    // A check that failed part-way proves nothing about what it did not report.
    expect(report.coverage.completedChecks).toEqual(['persistence.cron', 'ssh.config'])
    expect(report.coverage.suppressedKeys).toEqual(['ssh.config:/etc/ssh/sshd_config', 'ssh.config:Banner missing'])
  })

  it('reports a host check that did not run as a failure, not a clean host', async () => {
    const engine = new EngineClient({ zavBinary: fakeZav('zav-broken', '', 2, 'zav: host scan failed: OutOfMemory') })
    await expect(engine.runHostChecks()).rejects.toThrow('zav host failed: zav: host scan failed: OutOfMemory')
  })

  it('turns vulnerability findings into CVE exposures', () => {
    const audit = cveAuditReportFromZav(readZavReport({ exitCode: 14, stdout: JSON.stringify(hostReport()), stderr: '' }, 'audit'))
    expect(audit.exposures).toEqual([{
      package: 'openssl',
      ecosystem: 'dpkg',
      installedVersion: '3.0.1',
      fixedVersion: '3.0.7',
      cveId: 'CVE-2022-3602',
      cvss: 7.5,
      severity: 'critical',
      kev: true,
      kevDueDate: null,
    }])
    expect(audit.checks).toEqual(['persistence.cron', 'vulnerability.packages'])
  })

  it('refuses an audit that could not check installed software', async () => {
    const noIndex = hostReport({
      findings: [],
      checks: ['vulnerability.packages'],
      coverage: [{ check: 'vulnerability.packages', reason: 'no .zavcve index loaded; run zav cve fetch, then zav cve compile' }],
    })
    const engine = new EngineClient({ zavBinary: fakeZav('zav-no-index', JSON.stringify(noIndex), 0) })
    await expect(engine.runCveAudit()).rejects.toThrow('the CVE audit did not run: no .zavcve index loaded')
  })

  it('names ecosystems in Guardian\'s terms', () => {
    expect(packageEcosystem('Ubuntu:24.04:LTS')).toBe('dpkg')
    expect(packageEcosystem('Rocky Linux:9')).toBe('rpm')
    expect(packageEcosystem('Alpine:v3.20')).toBe('apk')
    expect(packageEcosystem('PyPI')).toBe('pypi')
    expect(packageEcosystem('crates.io')).toBe('cargo')
    expect(packageEcosystem('homebrew')).toBe('homebrew')
    expect(packageEcosystem('banner')).toBe('other')
  })

  it('keeps finding keys within the server\'s limit', () => {
    const key = zavFindingKey({ check: 'integrity.files', subject: `/${'a'.repeat(400)}`, title: 't' })
    expect(key.length).toBeLessThanOrEqual(255)
    expect(key.startsWith('integrity.files:sha256:')).toBe(true)
  })
})
