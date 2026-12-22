import { beforeAll, describe, expect, it, spyOn } from 'bun:test'
import { configureMalwareBazaar } from '../../app/Guardian/operator/feeds'
import { getRetentionPolicy } from '../../app/Guardian/retention'
import { getSecretSetting, getSetting, getSettingRaw, getSettingsSnapshot, setSetting, updateSettings } from '../../app/Guardian/settings'
import { createFederatedWafClient } from '../../app/Guardian/waf-federation'
import { freshDatabase } from '../support/database'

const actor = 'ops@example.test'

beforeAll(async () => {
  await freshDatabase()
})

describe('settings', () => {
  it('saves all of a change or none of it, naming every problem', async () => {
    await updateSettings({ staleHostMinutes: 45 }, actor)

    const refused = await updateSettings({
      staleHostMinutes: 20,
      correlationWindowMinutes: 2.5,
      retentionBatchSize: 6000,
      retentionScansDays: '90',
      colour: 'blue',
    }, actor).catch(e => e)
    expect(refused.status).toBe(422)
    expect(refused.message).toContain('unknown setting colour')
    expect(refused.message).toContain('correlationWindowMinutes must be a whole number from 1 to 1440')
    expect(refused.message).toContain('retentionBatchSize must be a whole number from 1 to 5000')
    expect(refused.message).toContain('retentionScansDays must be a whole number from 1 to 3650')
    // The valid part of a refused change is not applied either.
    expect(getSetting('stale_host_minutes')).toBe(45)

    expect((await updateSettings({ staleHostMinutes: 1 }, actor).catch(e => e)).message).toContain('staleHostMinutes must be a whole number from 2 to 10080')
    expect((await updateSettings({ retentionDetectionsDays: 3650, retentionBatchSize: 5000 }, actor)).changed).toEqual(['retention_detections_days', 'retention_batch_size'])
  })

  it('names only what differs as changed', async () => {
    await updateSettings({ staleHostMinutes: 45, retentionScansDays: 91, wafControllerUrl: 'https://waf.example.test', wafControllerToken: 'same-token' }, actor)
    expect((await updateSettings({ staleHostMinutes: 45, retentionScansDays: 92, wafControllerUrl: 'https://waf.example.test', wafControllerToken: 'same-token' }, actor)).changed).toEqual(['retention_scans_days'])
    expect((await updateSettings({ retentionScansDays: 90, wafControllerUrl: '', wafControllerToken: '' }, actor)).changed).toEqual(['retention_scans_days', 'waf_controller_url', 'waf_controller_token'])
  })

  it('reads every setting in one query, with the stored values and defaults the single reads give', () => {
    setSetting('correlation_window_minutes', 'not a number', actor)
    setSetting('retention_batch_size', 250, actor)
    setSetting('malwarebazaar_terms_accepted', 'true', actor)
    const reads = spyOn(db, 'selectFrom')
    try {
      const snapshot = getSettingsSnapshot()
      expect(reads).toHaveBeenCalledTimes(1)
      expect(snapshot.staleHostMinutes).toBe(getSetting('stale_host_minutes'))
      expect(snapshot.correlationWindowMinutes).toBe(60)
      expect(snapshot.malwareBazaarTermsAccepted).toBe(true)
      expect(snapshot.retention.batchSize).toBe(250)
      expect(snapshot.retention.scansDays).toBe(90)

      reads.mockClear()
      expect(getRetentionPolicy().batchSize).toBe(250)
      expect(reads).toHaveBeenCalledTimes(1)
    }
    finally {
      reads.mockRestore()
      setSetting('correlation_window_minutes', 60, actor)
    }
  })

  it('never lets the controller token go over plain http to another machine', async () => {
    await expect(updateSettings({ wafControllerUrl: 'http://waf.internal.example:9443', wafControllerToken: 'ctl-token-1' }, actor)).rejects.toThrow('must use https://')
    await updateSettings({ wafControllerUrl: 'https://waf.internal.example:9443', wafControllerToken: 'ctl-token-1' }, actor)
    // With the token stored, moving the controller to plain http is refused too.
    await expect(updateSettings({ wafControllerUrl: 'http://waf.internal.example:9443' }, actor)).rejects.toThrow('must use https://')
    // This machine is fine, and so is plain http once the token is cleared.
    await updateSettings({ wafControllerUrl: 'http://127.0.0.1:9443' }, actor)
    await updateSettings({ wafControllerUrl: 'http://waf.internal.example:9443', wafControllerToken: '' }, actor)
    expect(getSettingsSnapshot().wafControllerTokenConfigured).toBe(false)
  })

  it('refuses to send a token stored before the rule over plain http', async () => {
    setSetting('waf_controller_url', 'http://waf.internal.example:9443', 'legacy')
    setSetting('waf_controller_token', 'legacy-token', 'legacy')
    await expect(createFederatedWafClient()).rejects.toThrow('must use https://')
  })

  it('keeps secrets encrypted at rest and upgrades one stored in plaintext as it is read', async () => {
    setSetting('waf_controller_token', 'stored-before-encryption', 'legacy')
    expect(await getSecretSetting('waf_controller_token')).toBe('stored-before-encryption')
    const upgraded = getSettingRaw('waf_controller_token')!
    expect(upgraded.startsWith('enc:')).toBe(true)
    expect(upgraded).not.toContain('stored-before-encryption')
    expect(await getSecretSetting('waf_controller_token')).toBe('stored-before-encryption')

    await updateSettings({ wafControllerUrl: 'https://waf.internal.example:9443', wafControllerToken: 'ctl-token-2' }, actor)
    expect(getSettingRaw('waf_controller_token')).not.toContain('ctl-token-2')
    expect(await getSecretSetting('waf_controller_token')).toBe('ctl-token-2')

    await configureMalwareBazaar({ enabled: true, apiKey: 'mb-key-12345678', termsAccepted: true }, actor)
    expect(getSettingRaw('malwarebazaar_api_key')).not.toContain('mb-key-12345678')
    expect(await getSecretSetting('malwarebazaar_api_key')).toBe('mb-key-12345678')
    // Turning it off and on again keeps the stored key.
    await configureMalwareBazaar({ enabled: false }, actor)
    expect((await configureMalwareBazaar({ enabled: true }, actor)).malwareBazaarKeyConfigured).toBe(true)
  })

  it('refuses a MalwareBazaar change whose fields are not the types they name, and leaves the feed as it was', async () => {
    await configureMalwareBazaar({ enabled: false }, actor)
    // "false" would read as true, and "no" would pass the terms check before being stored as false.
    for (const body of [
      { enabled: 'false' },
      { enabled: true, apiKey: 'mb-key-12345678', termsAccepted: 'no' },
      { enabled: true, apiKey: 12345678 },
      {},
    ]) {
      const refused = await configureMalwareBazaar(body as never, actor).then(() => null, (error: { status?: number }) => error)
      expect(refused?.status).toBe(422)
    }
    expect(getSetting('malwarebazaar_enabled')).toBe(false)
  })
})
