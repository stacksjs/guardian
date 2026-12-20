/**
 * Idempotent realistic fleet seeder for local demos, browser QA, and P10.16 verification.
 */
import { createEnrolmentToken, enrolHost, ingestCveExposure, ingestFindings, ingestScans, ingestWafEvents } from './ingest'
import { assignPolicyRecord, createPolicyRecord } from './operator/policies'
import { proposeVirtualPatchesForHost } from './virtual-patch'
import { addSiteExclusion, getOrCreateSiteGraduation } from './waf-enforcement'

export function seedGuardianDemoFleet(): { hostsSeeded: number, skipped: boolean } {
  if (Host.where('name', 'edge-lon-01').first())
    return { hostsSeeded: 0, skipped: true }

  const now = Date.now()
  const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString()

  // 1. Healthy + active Linux edge server serving sites through zig-waf
  const edgeToken = createEnrolmentToken('seed-edge', 1)
  const edge = enrolHost({ token: edgeToken, name: 'edge-lon-01', platform: 'linux', role: 'server', agentVersion: '0.1.0' })
  const edgeHost = Host.find(edge.hostId)!
  edgeHost.update({ databaseVersion: '28187', protection: JSON.stringify({ realtime: true, daemonHealthy: true }), lastSeenAt: iso(-60_000) })

  ingestScans(edgeHost, [{
    scanKey: 'seed-scan-edge-1',
    target: '/var/www/uploads',
    trigger: 'upload',
    startedAt: iso(-900_000),
    finishedAt: iso(-895_000),
    files: 42,
    bytes: 1_240_000,
    engineVersion: 'zav 0.1.0',
    databaseVersion: '28187',
    detections: [{
      path: '/var/www/uploads/invoice-dropper.php',
      signature: 'Php.Webshell.Generic-1',
      source: 'guardian',
      severity: 'critical',
      sha256: 'b10a8db164e0754105b7a99be72e3fe5b10a8db164e0754105b7a99be72e3fe5',
      action: 'quarantined',
      quarantine: { storedAt: '/var/lib/guardian/quarantine/webshell.quar', size: 2048 },
    }],
  }])

  ingestFindings(edgeHost, [
    {
      findingKey: 'persistence.cron:/etc/cron.d/tmp-fetch',
      check: 'persistence.cron_download',
      category: 'persistence',
      severity: 'high',
      title: 'Suspicious cron entry downloads payload into /tmp',
      remediation: 'Remove /etc/cron.d/tmp-fetch and inspect recent shell history.',
      seenAt: iso(-840_000),
    },
    {
      findingKey: 'hardening.ssh_password',
      check: 'ssh.password_auth',
      category: 'hardening',
      severity: 'medium',
      title: 'SSH password authentication is enabled',
      remediation: 'Set PasswordAuthentication no in /etc/ssh/sshd_config and reload sshd.',
      seenAt: iso(-3_600_000),
    },
  ])

  ingestCveExposure(edgeHost, {
    inventoryRun: 'seed-cve-run-edge',
    exposures: [
      {
        package: 'nginx',
        ecosystem: 'dpkg',
        installedVersion: '1.24.0-1',
        fixedVersion: '1.24.0-2',
        cveId: 'CVE-2026-21401',
        cvss: 9.8,
        severity: 'critical',
        kev: true,
        kevDueDate: '2026-12-28',
      },
      {
        package: 'openssl',
        ecosystem: 'dpkg',
        installedVersion: '3.0.11-1',
        fixedVersion: '3.0.14-1',
        cveId: 'CVE-2026-18842',
        cvss: 8.1,
        severity: 'high',
        kev: false,
      },
    ],
  })

  ingestWafEvents(edgeHost, [
    {
      eventId: 'seed-waf-1',
      occurredAt: iso(-960_000),
      site: 'shop.example',
      ruleId: 933100,
      anomalyScore: 10,
      action: 'logged',
      clientIp: '203.0.113.42',
      method: 'POST',
      path: '/uploads',
      messages: ['PHP Injection Attack: High-Risk PHP Function Name Found'],
    },
    {
      eventId: 'seed-waf-2',
      occurredAt: iso(-940_000),
      site: 'shop.example',
      ruleId: 932100,
      anomalyScore: 12,
      action: 'logged',
      clientIp: '203.0.113.42',
      method: 'POST',
      path: '/uploads',
      messages: ['Remote Command Execution: Unix Command Injection'],
    },
    {
      eventId: 'seed-waf-3',
      occurredAt: iso(-600_000),
      site: 'shop.example',
      ruleId: 941100,
      anomalyScore: 5,
      action: 'logged',
      clientIp: '198.51.100.14',
      method: 'POST',
      path: '/api/editor/save',
      messages: ['XSS Attack Detected via libinjection'],
    },
    {
      eventId: 'seed-waf-4',
      occurredAt: iso(-500_000),
      site: 'shop.example',
      ruleId: 941100,
      anomalyScore: 5,
      action: 'logged',
      clientIp: '198.51.100.14',
      method: 'POST',
      path: '/api/editor/save',
      messages: ['XSS Attack Detected via libinjection'],
    },
  ])

  getOrCreateSiteGraduation('shop.example', edge.hostId)
  addSiteExclusion('shop.example', {
    ruleId: 941100,
    pathPattern: '^/api/editor/',
    reason: 'Rich HTML editor posts sanitized markup',
  }, 'seeder@guardian.local')
  proposeVirtualPatchesForHost(edge.hostId)

  // 2. Healthy macOS desktop
  const macToken = createEnrolmentToken('seed-mac', 1)
  const mac = enrolHost({ token: macToken, name: 'workstation-mac-01', platform: 'macos', role: 'desktop', agentVersion: '0.1.0' })
  const macHost = Host.find(mac.hostId)!
  macHost.update({ databaseVersion: '28187', protection: JSON.stringify({ realtime: true, daemonHealthy: true }), lastSeenAt: iso(-120_000) })

  ingestScans(macHost, [{
    scanKey: 'seed-scan-mac-1',
    target: '/Users/operator/Downloads',
    trigger: 'realtime',
    startedAt: iso(-1_800_000),
    finishedAt: iso(-1_799_000),
    files: 1,
    bytes: 68,
    engineVersion: 'zav 0.1.0',
    databaseVersion: '28187',
    detections: [{
      path: '/Users/operator/Downloads/eicar.com',
      signature: 'Eicar-Test-Signature',
      source: 'clamav',
      severity: 'high',
      sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
      action: 'quarantined',
      quarantine: { storedAt: 'quarantine/eicar-mac.quar', size: 68 },
    }],
  }])

  // 3. Stale Linux worker (last seen 3 hours ago)
  const staleToken = createEnrolmentToken('seed-stale', 1)
  const stale = enrolHost({ token: staleToken, name: 'worker-fra-02', platform: 'linux', role: 'server', agentVersion: '0.1.0' })
  const staleHost = Host.find(stale.hostId)!
  staleHost.update({ databaseVersion: '28180', protection: JSON.stringify({ realtime: false, daemonHealthy: false }), lastSeenAt: iso(-3 * 3_600_000) })

  // 4. Signature feeds
  const existingFeeds = db.selectFrom('signature_feeds').select(['name']).get() as Array<{ name: string }>
  const feedNames = new Set(existingFeeds.map(f => f.name))
  const seedFeeds = [
    { name: 'ClamAV Main + Daily', source: 'clamav', version: '28187', enabled: true, last_updated_at: iso(-2 * 3_600_000) },
    { name: 'Guardian Rules', source: 'guardian', version: '12', enabled: true, last_updated_at: iso(-1 * 3_600_000) },
    { name: 'CVE Index (KEV + NVD + OSV)', source: 'kev', version: '48', enabled: true, last_updated_at: iso(-3 * 3_600_000) },
    { name: 'MalwareBazaar SHA-256', source: 'malwarebazaar', version: null, enabled: false, last_updated_at: null },
  ] as const
  for (const f of seedFeeds) {
    if (!feedNames.has(f.name)) {
      db.insertInto('signature_feeds').values({
        name: f.name,
        source: f.source,
        version: f.version,
        enabled: f.enabled,
        last_updated_at: f.last_updated_at,
        created_at: iso(0),
        updated_at: iso(0),
      }).execute()
    }
  }

  // 5. Default policy + assignment
  if (!db.selectFrom('policies').select(['id']).where('name', '=', 'production-servers').first()) {
    const pol = createPolicyRecord({
      name: 'production-servers',
      description: 'Fail-closed scanning for Stacks boxes and edge hosts',
      surfaces: ['uploads', 'mail', 'realtime'],
      exclusions: ['**/.git/**', '**/node_modules/**'],
      failClosed: true,
      schedule: '0 3 * * *',
    }, 'seeder@guardian.local')
    assignPolicyRecord(pol.id, { targetType: 'role', targetValue: 'server' }, 'seeder@guardian.local')
  }

  return { hostsSeeded: 3, skipped: false }
}
