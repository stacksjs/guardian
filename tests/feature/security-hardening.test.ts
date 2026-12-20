import { beforeAll, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { assignRole, createRole, findRole } from '@stacksjs/auth/rbac'
import { config } from '@stacksjs/config'
import User from '@stacksjs/defaults/app/Models/User'
import { http } from '@stacksjs/testing'
import { EICAR_TEST_STRING, QuarantineStore, isQuarantineVaultFramed } from '../../packages/core/src'
import { validateOutboundUrl } from '../../app/Guardian/url-safety'
import { freshDatabase } from '../support/database'

const onPostgres = config.database?.default === 'postgres'

describe('defanged GDQR quarantine vault envelope (#57)', () => {
  it('defangs EICAR on disk with GDQR header, verifies integrity, restores exact bytes and mode, and supports legacy raw blobs', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-vault-'))
    const workDir = path.join(tmpDir, 'work')
    const vaultDir = path.join(tmpDir, 'quarantine')
    fs.mkdirSync(workDir, { recursive: true })

    try {
      const store = new QuarantineStore(vaultDir)
      const eicarPath = path.join(workDir, 'eicar-script.sh')
      fs.writeFileSync(eicarPath, EICAR_TEST_STRING, { mode: 0o755 })

      const rec = store.quarantineFile(eicarPath, {
        signature: 'Eicar-Test-Signature',
        source: 'clamav',
        severity: 'high',
      })

      // The on-disk blob must carry the GDQR frame and NEVER contain the plaintext EICAR bytes
      const rawOnDisk = new Uint8Array(fs.readFileSync(rec.storedPath))
      expect(isQuarantineVaultFramed(rawOnDisk)).toBe(true)
      expect(Buffer.from(rawOnDisk).toString('utf8')).not.toContain('EICAR-STANDARD-ANTIVIRUS-TEST-FILE')
      expect((fs.statSync(rec.storedPath).mode & 0o777)).toBe(0o600)
      expect(store.verify(rec.id).ok).toBe(true)

      // Tampering a single byte inside the framed blob fails verify()
      const tampered = new Uint8Array(rawOnDisk)
      tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0xFF
      fs.writeFileSync(rec.storedPath, tampered, { mode: 0o600 })
      expect(store.verify(rec.id).ok).toBe(false)

      // Restore original framed blob and verify bit-for-bit + POSIX mode restore
      fs.writeFileSync(rec.storedPath, rawOnDisk, { mode: 0o600 })
      expect(store.verify(rec.id).ok).toBe(true)
      const restored = await store.restore(rec.id, { overrideSignature: true, reason: 'Vault round-trip test' })
      expect(restored.state).toBe('restored')
      expect(fs.readFileSync(eicarPath, 'utf8')).toBe(EICAR_TEST_STRING)
      expect((fs.statSync(eicarPath).mode & 0o777)).toBe(0o755)

      // Backwards compatibility: legacy unframed raw .quar blob still verifies and restores
      const legacyPath = path.join(workDir, 'legacy.txt')
      fs.writeFileSync(legacyPath, 'legacy-quarantine-content', { mode: 0o640 })
      const legacyRec = store.quarantineFile(legacyPath, {
        signature: 'Legacy.Test',
        source: 'guardian',
        severity: 'medium',
      })
      // Overwrite framed blob with raw unframed plaintext to simulate a pre-GDQR vault entry
      fs.writeFileSync(legacyRec.storedPath, 'legacy-quarantine-content', { mode: 0o600 })
      expect(isQuarantineVaultFramed(new Uint8Array(fs.readFileSync(legacyRec.storedPath)))).toBe(false)
      expect(store.verify(legacyRec.id).ok).toBe(true)
      await store.restore(legacyRec.id, { overrideSignature: true, reason: 'Legacy compat check' })
      expect(fs.readFileSync(legacyPath, 'utf8')).toBe('legacy-quarantine-content')
    }
    finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

describe.skipIf(onPostgres)('outbound SSRF URL protection (#58)', () => {
  let operator: { id: number }

  beforeAll(async () => {
    await freshDatabase()
    operator = await User.create({ name: 'SSRF Operator', email: 'ssrf-op@example.test', password: 'password-for-ssrf' }) as { id: number }
    const guard = (config.auth?.adminRole && typeof config.auth.adminRole === 'object' ? config.auth.adminRole.guard : undefined) ?? 'web'
    if (!await findRole('admin', guard))
      await createRole('admin', guard)
    await assignRole(operator.id, 'admin', guard)
  })

  it('blocks non-HTTP(S) schemes, credentials, cloud metadata IPs, and private networks when disallowed', () => {
    const blocked = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/_INFO',
      'https://user:secret@hooks.example.com/alert',
      'http://169.254.169.254/latest/meta-data/',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://[fd00:ec2::254]/latest/meta-data/',
      'http://[fe80::1]/',
      'http://0.0.0.0:8080/hook',
    ]
    for (const url of blocked)
      expect(() => validateOutboundUrl(url, { allowPrivateNetworks: true })).toThrow()

    // Private ranges blocked when allowPrivateNetworks=false, allowed when true
    for (const priv of ['http://127.0.0.1:8080/hook', 'http://localhost:3000/hook', 'http://10.0.0.5/hook', 'http://192.168.1.2/hook', 'http://[::1]:8080/hook']) {
      expect(() => validateOutboundUrl(priv, { allowPrivateNetworks: false })).toThrow()
      expect(validateOutboundUrl(priv, { allowPrivateNetworks: true }).hostname.length).toBeGreaterThan(0)
    }

    // Standard public HTTPS webhooks always pass
    expect(validateOutboundUrl('https://hooks.slack.com/services/T0/B0/XYZ', { allowPrivateNetworks: false }).protocol).toBe('https:')
  })

  it('rejects SSRF URLs with HTTP 422 on alert channel creation and WAF controller settings', async () => {
    const metaChannel = await http.post('/api/operator/alerts/channels', {
      actingAs: operator,
      body: {
        name: 'Metadata SSRF',
        kind: 'webhook',
        url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      },
    })
    expect(metaChannel.status).toBe(422)

    const fileChannel = await http.post('/api/operator/alerts/channels', {
      actingAs: operator,
      body: {
        name: 'File SSRF',
        kind: 'webhook',
        url: 'file:///etc/shadow',
      },
    })
    expect(fileChannel.status).toBe(422)

    const wafMeta = await http.patch('/api/operator/settings', {
      actingAs: operator,
      body: { wafControllerUrl: 'http://metadata.google.internal/computeMetadata/v1/' },
    })
    expect(wafMeta.status).toBe(422)
  })
})
