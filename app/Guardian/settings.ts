/**
 * Typed operator settings backed by the `guardian_settings` table.
 *
 * Keeps configurable knobs (stale host threshold, correlation window, zig-waf controller URL and
 * token, and MalwareBazaar opt-in state) persisted in the database without mutating env files.
 * Secrets are stored encrypted with the app key and read only through `getSecretSetting`.
 */
import { HttpError } from '@stacksjs/error-handling'
import { decrypt, encrypt, needsReencryption } from '@stacksjs/security'

export const SETTING_DEFAULTS = {
  stale_host_minutes: 30,
  correlation_window_minutes: 60,
  waf_controller_url: '',
  waf_controller_token: '',
  malwarebazaar_enabled: false,
  malwarebazaar_api_key: '',
  malwarebazaar_terms_accepted: false,
  retention_waf_events_days: 30,
  retention_scans_days: 90,
  retention_detections_days: 180,
  retention_host_commands_days: 30,
  retention_batch_size: 500,
} as const

export type SettingKey = keyof typeof SETTING_DEFAULTS

/** Settings that hold a secret: stored encrypted, never returned, read with `getSecretSetting`. */
export const SECRET_SETTINGS = ['waf_controller_token', 'malwarebazaar_api_key'] as const
export type SecretSettingKey = typeof SECRET_SETTINGS[number]
export type PlainSettingKey = Exclude<SettingKey, SecretSettingKey>

/** Marks a stored secret as ciphertext; a value without it was stored before secrets were encrypted. */
const ENCRYPTED = 'enc:'

export function getSettingRaw(key: string): string | null {
  const row = db.selectFrom('guardian_settings').selectAll().where('key', '=', key).first() as { value?: string } | undefined
  return row?.value ?? null
}

export function getSetting<K extends PlainSettingKey>(key: K): (typeof SETTING_DEFAULTS)[K] {
  const raw = getSettingRaw(key)
  if (raw === null)
    return SETTING_DEFAULTS[key]
  const fallback = SETTING_DEFAULTS[key]
  if (typeof fallback === 'number') {
    const parsed = Number(raw)
    return (Number.isFinite(parsed) ? parsed : fallback) as (typeof SETTING_DEFAULTS)[K]
  }
  if (typeof fallback === 'boolean')
    return (raw === 'true' || raw === '1') as (typeof SETTING_DEFAULTS)[K]
  return raw as (typeof SETTING_DEFAULTS)[K]
}

export function setSetting(key: string, value: string | number | boolean, updatedBy: string): void {
  const serialized = String(value)
  const existing = db.selectFrom('guardian_settings').selectAll().where('key', '=', key).first() as { id?: number } | undefined
  const now = new Date().toISOString()
  if (existing?.id) {
    db.updateTable('guardian_settings')
      .set({ value: serialized, updated_by: updatedBy, updated_at: now })
      .where('id', '=', existing.id)
      .execute()
  }
  else {
    db.insertInto('guardian_settings')
      .values({ key, value: serialized, updated_by: updatedBy, created_at: now, updated_at: now })
      .execute()
  }
}

/** Whether a secret setting holds a value, without decrypting it. */
export function isSecretConfigured(key: SecretSettingKey): boolean {
  return (getSettingRaw(key) ?? '').length > 0
}

/** Store a secret encrypted with the app key; an empty value clears it. */
export async function setSecretSetting(key: SecretSettingKey, value: string, updatedBy: string): Promise<void> {
  setSetting(key, value ? `${ENCRYPTED}${await encrypt(value)}` : '', updatedBy)
}

/**
 * A secret setting in plaintext, or '' when none is set. One stored before secrets were encrypted,
 * or under a previous app key, is encrypted again under the current key as it is read.
 */
export async function getSecretSetting(key: SecretSettingKey): Promise<string> {
  const stored = getSettingRaw(key) ?? ''
  if (!stored)
    return ''
  if (!stored.startsWith(ENCRYPTED)) {
    await setSecretSetting(key, stored, 'system:encrypt-secrets')
    return stored
  }
  const ciphertext = stored.slice(ENCRYPTED.length)
  let plaintext: string
  try {
    plaintext = await decrypt(ciphertext)
  }
  catch {
    throw new HttpError(500, `The stored ${key} cannot be decrypted with APP_KEY. If the key was rotated, list the old one in APP_PREVIOUS_KEYS; otherwise enter the secret again.`)
  }
  if (await needsReencryption(ciphertext))
    await setSecretSetting(key, plaintext, 'system:encrypt-secrets')
  return plaintext
}

export interface GuardianSettingsSnapshot {
  staleHostMinutes: number
  correlationWindowMinutes: number
  wafControllerUrl: string
  wafControllerTokenConfigured: boolean
  malwareBazaarEnabled: boolean
  malwareBazaarKeyConfigured: boolean
  malwareBazaarTermsAccepted: boolean
  retention: {
    wafEventsDays: number
    scansDays: number
    detectionsDays: number
    hostCommandsDays: number
    batchSize: number
  }
}

/** Public-safe settings view for the dashboard: secrets are never returned in plaintext. */
export function getSettingsSnapshot(): GuardianSettingsSnapshot {
  return {
    staleHostMinutes: getSetting('stale_host_minutes'),
    correlationWindowMinutes: getSetting('correlation_window_minutes'),
    wafControllerUrl: getSetting('waf_controller_url'),
    wafControllerTokenConfigured: isSecretConfigured('waf_controller_token'),
    malwareBazaarEnabled: getSetting('malwarebazaar_enabled'),
    malwareBazaarKeyConfigured: isSecretConfigured('malwarebazaar_api_key'),
    malwareBazaarTermsAccepted: getSetting('malwarebazaar_terms_accepted'),
    retention: {
      wafEventsDays: getSetting('retention_waf_events_days'),
      scansDays: getSetting('retention_scans_days'),
      detectionsDays: getSetting('retention_detections_days'),
      hostCommandsDays: getSetting('retention_host_commands_days'),
      batchSize: getSetting('retention_batch_size'),
    },
  }
}
