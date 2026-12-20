import { beforeAll, describe, expect, it } from 'bun:test'
import { configureMalwareBazaar } from '../../app/Guardian/operator-api'
import { getSecretSetting, getSettingRaw, setSecretSetting, setSetting } from '../../app/Guardian/settings'
import { freshDatabase } from '../support/database'

const actor = 'ops@example.test'

beforeAll(async () => {
  await freshDatabase()
})

describe('secret settings', () => {
  it('keeps secrets encrypted at rest and upgrades one stored in plaintext as it is read', async () => {
    setSetting('waf_controller_token', 'stored-before-encryption', 'legacy')
    expect(await getSecretSetting('waf_controller_token')).toBe('stored-before-encryption')
    const upgraded = getSettingRaw('waf_controller_token')!
    expect(upgraded.startsWith('enc:')).toBe(true)
    expect(upgraded).not.toContain('stored-before-encryption')
    expect(await getSecretSetting('waf_controller_token')).toBe('stored-before-encryption')

    await setSecretSetting('waf_controller_token', 'ctl-token-2', actor)
    expect(getSettingRaw('waf_controller_token')).not.toContain('ctl-token-2')
    expect(await getSecretSetting('waf_controller_token')).toBe('ctl-token-2')

    await configureMalwareBazaar({ enabled: true, apiKey: 'mb-key-12345678', termsAccepted: true }, actor)
    expect(getSettingRaw('malwarebazaar_api_key')).not.toContain('mb-key-12345678')
    expect(await getSecretSetting('malwarebazaar_api_key')).toBe('mb-key-12345678')
    // Turning it off and on again keeps the stored key.
    await configureMalwareBazaar({ enabled: false }, actor)
    expect((await configureMalwareBazaar({ enabled: true }, actor)).malwareBazaarKeyConfigured).toBe(true)
  })
})
