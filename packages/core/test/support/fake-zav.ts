/**
 * A stand-in for the zav binary in tests: a script that prints a fixed report and exits with a
 * fixed code, and a report shaped like `zav host --json` (schema zav.host.report/1).
 */
import * as fs from 'node:fs'
import * as path from 'node:path'

export function writeFakeZav(dir: string, name: string, stdout: string, exitCode: number, stderr = ''): string {
  const file = path.join(dir, name)
  const err = stderr ? `cat >&2 <<'GUARDIAN_ERR'\n${stderr}\nGUARDIAN_ERR\n` : ''
  fs.writeFileSync(file, `#!/bin/sh\ncat <<'GUARDIAN_EOF'\n${stdout}\nGUARDIAN_EOF\n${err}exit ${exitCode}\n`, { mode: 0o755 })
  return file
}

export function zavHostReport(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: 'zav.host.report/1',
    host: { os: 'linux', role: 'server', virtualized: false, desktop: false, services: [], privileged: true },
    tier: 'fast',
    score: 100,
    label: 'excellent',
    highest: null,
    exit_code: 0,
    findings: [],
    suppressed: [],
    disabled: [],
    coverage: [],
    checks: ['persistence.cron', 'vulnerability.packages'],
    ...overrides,
  }
}

export const CRON_FINDING = {
  check: 'persistence.cron',
  severity: 'medium',
  category: 'persistence',
  title: 'cron job downloads and runs a script',
  description: 'A cron entry pipes a download into a shell.',
  remediation: 'Remove the entry if you did not add it.',
  cve: [],
  subject: '/etc/cron.d/updater',
  details: {},
}

export const OPENSSL_FINDING = {
  check: 'vulnerability.package',
  severity: 'critical',
  category: 'vulnerability',
  title: 'openssl 3.0.1 is affected by CVE-2022-3602 (known exploited)',
  description: 'openssl 3.0.1 (Debian:12, from /var/lib/dpkg/status) matches CVE-2022-3602.',
  remediation: 'Upgrade openssl to 3.0.7 or later.',
  cve: ['CVE-2022-3602'],
  subject: '/var/lib/dpkg/status',
  details: { ecosystem: 'Debian:12', package: 'openssl', version: '3.0.1', fixed: '3.0.7', kev: 'true', ransomware: 'false', cvss: '7.5' },
}
