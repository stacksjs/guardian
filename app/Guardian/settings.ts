/**
 * Typed operator settings backed by the `guardian_settings` table.
 *
 * Keeps configurable knobs (stale host threshold, correlation window, zig-waf controller URL and
 * token, and MalwareBazaar opt-in state) persisted in the database without mutating env files.
 * Secrets are stored encrypted with the app key and read only through `getSecretSetting`.
 */
import { HttpError } from '@stacksjs/error-handling'
import { decrypt, encrypt, needsReencryption } from '@stacksjs/security'
import { isLoopbackHost, validateOutboundUrl } from './url-safety'

const SETTING_DEFAULTS = {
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
const SECRET_SETTINGS = ['waf_controller_token', 'malwarebazaar_api_key'] as const
export type SecretSettingKey = typeof SECRET_SETTINGS[number]
export type PlainSettingKey = Exclude<SettingKey, SecretSettingKey>

/** A setting's type: its default's kind, not the default itself, since a stored value replaces it. */
export type SettingValue<K extends SettingKey> = (typeof SETTING_DEFAULTS)[K] extends number
  ? number
  : (typeof SETTING_DEFAULTS)[K] extends boolean ? boolean : string

/** Marks a stored secret as ciphertext; a value without it was stored before secrets were encrypted. */
const ENCRYPTED = 'enc:'

export function getSettingRaw(key: string): string | null {
  const row = db.selectFrom('guardian_settings').selectAll().where('key', '=', key).first() as { value?: string } | undefined
  return row?.value ?? null
}

export function getSetting<K extends PlainSettingKey>(key: K): SettingValue<K> {
  return parseSetting(key, getSettingRaw(key))
}

/** A stored value as its setting's type, or the default when none is stored or it does not parse. */
function parseSetting<K extends PlainSettingKey>(key: K, raw: string | null): SettingValue<K> {
  if (raw === null)
    return SETTING_DEFAULTS[key] as SettingValue<K>
  const fallback = SETTING_DEFAULTS[key]
  if (typeof fallback === 'number') {
    const parsed = Number(raw)
    return (Number.isFinite(parsed) ? parsed : fallback) as SettingValue<K>
  }
  if (typeof fallback === 'boolean')
    return (raw === 'true' || raw === '1') as SettingValue<K>
  return raw as SettingValue<K>
}

/** Every setting there is, read in one query; the rows other code stores are left out. */
export interface SettingsView {
  get: <K extends PlainSettingKey>(key: K) => SettingValue<K>
  /** Whether a secret setting holds a value, without decrypting it. */
  isConfigured: (key: SecretSettingKey) => boolean
}

export function readSettings(): SettingsView {
  const keys = Object.keys(SETTING_DEFAULTS)
  const rows = db.selectFrom('guardian_settings').selectAll().where('key', 'in', keys).get() as Array<{ key: string, value: string | null }>
  const stored = new Map(rows.map(row => [String(row.key), row.value ?? null]))
  return {
    get: key => parseSetting(key, stored.get(key) ?? null),
    isConfigured: key => (stored.get(key) ?? '').length > 0,
  }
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
function isSecretConfigured(key: SecretSettingKey): boolean {
  return (getSettingRaw(key) ?? '').length > 0
}

/** A secret as it is stored: encrypted with the app key, or '' for none. */
export async function sealSecret(value: string): Promise<string> {
  return value ? `${ENCRYPTED}${await encrypt(value)}` : ''
}

/**
 * A stored secret in plaintext. `stale` says to store it again: it was stored before secrets were
 * encrypted, or under a previous app key. `what` names it in the error when it cannot be read.
 */
export async function openSecret(stored: string, what: string): Promise<{ value: string, stale: boolean }> {
  if (!stored.startsWith(ENCRYPTED))
    return { value: stored, stale: stored.length > 0 }
  const ciphertext = stored.slice(ENCRYPTED.length)
  let value: string
  try {
    value = await decrypt(ciphertext)
  }
  catch {
    throw new HttpError(500, `The stored ${what} cannot be decrypted with APP_KEY. If the key was rotated, list the old one in APP_PREVIOUS_KEYS; otherwise enter the secret again.`)
  }
  return { value, stale: await needsReencryption(ciphertext) }
}

/** Store a secret encrypted with the app key; an empty value clears it. */
export async function setSecretSetting(key: SecretSettingKey, value: string, updatedBy: string): Promise<void> {
  setSetting(key, await sealSecret(value), updatedBy)
}

/**
 * A secret setting in plaintext, or '' when none is set. One stored before secrets were encrypted,
 * or under a previous app key, is encrypted again under the current key as it is read.
 */
export async function getSecretSetting(key: SecretSettingKey): Promise<string> {
  const { value, stale } = await openSecret(getSettingRaw(key) ?? '', key)
  if (stale)
    await setSecretSetting(key, value, 'system:encrypt-secrets')
  return value
}

/** Whether a bearer token may go to this URL: over https, or to this machine. */
export function tokenTravelsSafely(url: string): boolean {
  if (!URL.canParse(url))
    return false
  const parsed = new URL(url)
  return parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))
}

/** The numeric settings an operator can change, with the range each must fall in. */
const NUMERIC_SETTINGS = {
  staleHostMinutes: { key: 'stale_host_minutes', min: 2, max: 10_080 },
  correlationWindowMinutes: { key: 'correlation_window_minutes', min: 1, max: 1_440 },
  retentionWafEventsDays: { key: 'retention_waf_events_days', min: 1, max: 3_650 },
  retentionScansDays: { key: 'retention_scans_days', min: 1, max: 3_650 },
  retentionDetectionsDays: { key: 'retention_detections_days', min: 1, max: 3_650 },
  retentionHostCommandsDays: { key: 'retention_host_commands_days', min: 1, max: 3_650 },
  retentionBatchSize: { key: 'retention_batch_size', min: 1, max: 5_000 },
} as const satisfies Record<string, { key: PlainSettingKey, min: number, max: number }>

const UPDATABLE = new Set<string>([...Object.keys(NUMERIC_SETTINGS), 'wafControllerUrl', 'wafControllerToken'])

/**
 * Apply an operator's settings change: all of it or, when any value is unknown, of the wrong type
 * or out of range, none of it, with every problem named. The controller token is only ever sent
 * over https (or to this machine), so a token with a plain http controller elsewhere is refused.
 */
export async function updateSettings(body: Record<string, unknown>, actor: string): Promise<{ snapshot: GuardianSettingsSnapshot, changed: string[] }> {
  const problems: string[] = []
  const unknown = Object.keys(body).filter(k => !UPDATABLE.has(k))
  if (unknown.length > 0)
    problems.push(`unknown setting${unknown.length === 1 ? '' : 's'} ${unknown.join(', ')}`)

  const numbers: Array<[PlainSettingKey, number]> = []
  for (const [field, { key, min, max }] of Object.entries(NUMERIC_SETTINGS)) {
    const value = body[field]
    if (value === undefined)
      continue
    if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max)
      problems.push(`${field} must be a whole number from ${min} to ${max}`)
    else
      numbers.push([key, value])
  }

  let url: string | undefined
  if (body.wafControllerUrl !== undefined) {
    if (typeof body.wafControllerUrl !== 'string') {
      problems.push('wafControllerUrl must be a string')
    }
    else {
      url = body.wafControllerUrl.trim()
      if (url) {
        try {
          validateOutboundUrl(url, { allowPrivateNetworks: true, fieldName: 'wafControllerUrl' })
        }
        catch (err) {
          problems.push(err instanceof HttpError ? err.message : 'wafControllerUrl is not a valid URL')
          url = undefined
        }
      }
    }
  }
  let token: string | undefined
  if (body.wafControllerToken !== undefined) {
    if (typeof body.wafControllerToken !== 'string')
      problems.push('wafControllerToken must be a string')
    else
      token = body.wafControllerToken.trim()
  }

  if (url !== undefined || token !== undefined) {
    const nextUrl = url ?? getSetting('waf_controller_url')
    const tokenSet = token !== undefined ? token.length > 0 : isSecretConfigured('waf_controller_token')
    if (nextUrl && tokenSet && !tokenTravelsSafely(nextUrl))
      problems.push('wafControllerUrl must use https:// while a controller token is set, so the token is never sent in the clear')
  }

  if (problems.length > 0)
    throw new HttpError(422, `Settings not saved: ${problems.join('; ')}.`)

  // The form sends every field, so only the values that differ count as changed.
  const changed: string[] = []
  for (const [key, value] of numbers) {
    if (Number(getSetting(key)) !== value)
      changed.push(key)
    setSetting(key, value, actor)
  }
  if (url !== undefined) {
    if (getSetting('waf_controller_url') !== url)
      changed.push('waf_controller_url')
    setSetting('waf_controller_url', url, actor)
  }
  if (token !== undefined) {
    // One that cannot be decrypted is being replaced, which is a change.
    const current = await getSecretSetting('waf_controller_token').catch(() => null)
    if (current !== token) {
      await setSecretSetting('waf_controller_token', token, actor)
      changed.push('waf_controller_token')
    }
  }
  return { snapshot: getSettingsSnapshot(), changed }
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
  const settings = readSettings()
  return {
    staleHostMinutes: settings.get('stale_host_minutes'),
    correlationWindowMinutes: settings.get('correlation_window_minutes'),
    wafControllerUrl: settings.get('waf_controller_url'),
    wafControllerTokenConfigured: settings.isConfigured('waf_controller_token'),
    malwareBazaarEnabled: settings.get('malwarebazaar_enabled'),
    malwareBazaarKeyConfigured: settings.isConfigured('malwarebazaar_api_key'),
    malwareBazaarTermsAccepted: settings.get('malwarebazaar_terms_accepted'),
    retention: {
      wafEventsDays: settings.get('retention_waf_events_days'),
      scansDays: settings.get('retention_scans_days'),
      detectionsDays: settings.get('retention_detections_days'),
      hostCommandsDays: settings.get('retention_host_commands_days'),
      batchSize: settings.get('retention_batch_size'),
    },
  }
}
