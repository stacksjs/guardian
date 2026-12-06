/**
 * Typed operator settings backed by the `guardian_settings` table.
 *
 * Keeps configurable knobs (stale host threshold, correlation window, zig-waf controller URL and
 * token, and MalwareBazaar opt-in state) persisted in the database without mutating env files.
 */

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

export function getSettingRaw(key: string): string | null {
  const row = db.selectFrom('guardian_settings').selectAll().where('key', '=', key).first() as { value?: string } | undefined
  return row?.value ?? null
}

export function getSetting<K extends SettingKey>(key: K): (typeof SETTING_DEFAULTS)[K] {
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
  const wafToken = getSetting('waf_controller_token')
  const mbKey = getSetting('malwarebazaar_api_key')
  return {
    staleHostMinutes: getSetting('stale_host_minutes'),
    correlationWindowMinutes: getSetting('correlation_window_minutes'),
    wafControllerUrl: getSetting('waf_controller_url'),
    wafControllerTokenConfigured: wafToken.trim().length > 0,
    malwareBazaarEnabled: getSetting('malwarebazaar_enabled'),
    malwareBazaarKeyConfigured: mbKey.trim().length > 0,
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
