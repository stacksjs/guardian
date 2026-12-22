/**
 * Published signature feeds, and the opt-in MalwareBazaar feed.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. Every change
 * records an entry in the audit log (app/Guardian/audit.ts).
 */
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit } from '../audit'
import { parseUtcMs } from '../risk-score'
import { flag, jsonColumn } from '../rows'
import { getSecretSetting, getSetting, getSettingsSnapshot, setSecretSetting, setSetting } from '../settings'
import { utcIso } from '../../../packages/core/src/time'

/** List signature feeds with coverage reports and MalwareBazaar opt-in status (P10.14). */
export function listSignatureFeeds(nowMs = Date.now()) {
  const rows = db.selectFrom('signature_feeds').selectAll().orderBy('id', 'asc').get() as Array<Record<string, unknown>>
  const settings = getSettingsSnapshot()

  const feeds = rows.map((f) => {
    const updatedAt = utcIso(f.last_updated_at)
    const updatedMs = parseUtcMs(updatedAt)
    const ageHours = Number.isFinite(updatedMs)
      ? Math.max(0, Math.round((nowMs - updatedMs) / 3_600_000))
      : null
    return {
      id: Number(f.id),
      name: String(f.name),
      source: String(f.source),
      kind: f.kind ? String(f.kind) : null,
      version: f.version ? String(f.version) : null,
      enabled: f.source === 'malwarebazaar' ? settings.malwareBazaarEnabled : flag(f.enabled),
      lastUpdatedAt: updatedAt,
      ageHours,
      sha256: f.sha256 ? String(f.sha256) : null,
      size: f.size === null || f.size === undefined ? null : Number(f.size),
      coverage: jsonColumn<Record<string, unknown> | null>(f.coverage, null),
    }
  })

  return {
    feeds,
    malwareBazaar: {
      enabled: settings.malwareBazaarEnabled,
      keyConfigured: settings.malwareBazaarKeyConfigured,
      termsAccepted: settings.malwareBazaarTermsAccepted,
      termsNotice: 'MalwareBazaar is opt-in, requires your own abuse.ch API key, and is governed by MalwareBazaar non-commercial terms.',
    },
  }
}

/**
 * A MalwareBazaar change as the request sent it, or 422. Each field must be the type it names:
 * the string "false" would otherwise switch the feed on, and "no" would pass the terms check.
 */
function malwareBazaarChange(body: unknown): { enabled: boolean, apiKey?: string, termsAccepted?: boolean } {
  const { enabled, apiKey, termsAccepted } = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>
  if (typeof enabled !== 'boolean')
    throw new HttpError(422, 'enabled must be true or false.')
  if (apiKey !== undefined && typeof apiKey !== 'string')
    throw new HttpError(422, 'apiKey must be text.')
  if (termsAccepted !== undefined && typeof termsAccepted !== 'boolean')
    throw new HttpError(422, 'termsAccepted must be true or false.')
  return { enabled, apiKey, termsAccepted }
}

/**
 * Enable or disable MalwareBazaar opt-in feed (P10.14).
 * Strictly enforces that enabling requires an API key AND explicit acceptance of non-commercial terms.
 */
export async function configureMalwareBazaar(
  body: { enabled: boolean, apiKey?: string, termsAccepted?: boolean },
  actor: string,
) {
  const input = malwareBazaarChange(body)
  const currentKey = await getSecretSetting('malwarebazaar_api_key')
  const nextKey = input.apiKey !== undefined ? input.apiKey.trim() : currentKey
  const termsAccepted = input.termsAccepted ?? getSetting('malwarebazaar_terms_accepted')

  if (input.enabled) {
    if (!nextKey || nextKey.length < 8)
      throw new HttpError(422, 'MalwareBazaar stays off until you enter your own API key (at least 8 characters).')
    if (!termsAccepted)
      throw new HttpError(422, 'You must acknowledge MalwareBazaar non-commercial terms before enabling the feed.')
  }

  setSetting('malwarebazaar_enabled', input.enabled, actor)
  if (input.apiKey !== undefined)
    await setSecretSetting('malwarebazaar_api_key', nextKey, actor)
  if (input.termsAccepted !== undefined)
    setSetting('malwarebazaar_terms_accepted', input.termsAccepted, actor)

  const mbRow = db.selectFrom('signature_feeds').selectAll().where('source', '=', 'malwarebazaar').first() as { id?: number } | undefined
  if (mbRow?.id) {
    db.updateTable('signature_feeds')
      .set({ enabled: input.enabled, updated_at: new Date().toISOString() })
      .where('id', '=', mbRow.id)
      .execute()
  }

  recordAudit({
    actor,
    action: input.enabled ? 'feed.malwarebazaar_enabled' : 'feed.malwarebazaar_disabled',
    targetType: 'signature_feed',
    targetId: 'malwarebazaar',
    metadata: { termsAccepted, keyConfigured: nextKey.length > 0 },
  })

  return getSettingsSnapshot()
}
