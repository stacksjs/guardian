/**
 * Alert notification engine (#49):
 * - Supports HTTPS webhooks (with HMAC-SHA256 `X-Guardian-Signature`), Slack/Discord webhooks,
 *   and email notifications via pluggable transport.
 * - Enforces deduplication cooldown windows per rule + dedupKey so event bursts coalesce.
 * - Retries transient failures with exponential backoff and logs delivery outcomes.
 * - Strips any secret/credential or quarantined file byte fields before serialization.
 */
import * as crypto from 'node:crypto'
import { mail } from '@stacksjs/email'
import { HttpError } from '@stacksjs/error-handling'
import { log } from '@stacksjs/logging'
import { recordAudit } from './audit'
import { getSettingRaw, openSecret, sealSecret, setSetting } from './settings'
import { type Severity, severityRank } from './severity'
import { createPinnedFetch, OutboundBlockedError } from './outbound'
import { outboundPolicy, validateOutboundUrl } from './url-safety'
import { jsonColumn } from './rows'

export type AlertChannelKind = 'webhook' | 'slack' | 'email'
export type AlertEventKind = 'detection' | 'kev_exposure' | 'incident' | 'stale_host' | 'test'

export interface AlertChannelRecord {
  id: string
  name: string
  kind: AlertChannelKind
  enabled: boolean
  /** Destination, stored with `sealSecret`: anyone who can read a webhook URL can post to it. */
  url?: string
  /** Host of `url`, which is all of it that is ever shown. */
  urlHost?: string
  /** Signing secret, stored with `sealSecret`. */
  secret?: string
  emailTo?: string
  createdAt: string
  updatedAt: string
}

export interface PublicAlertChannel {
  id: string
  name: string
  kind: AlertChannelKind
  enabled: boolean
  /** Whether a destination URL is stored. The URL itself is never returned. */
  urlConfigured: boolean
  /** Host of the destination, enough to tell channels apart without exposing the path. */
  urlHost?: string
  secretConfigured: boolean
  emailTo?: string
  createdAt: string
  updatedAt: string
}

export interface AlertRuleRecord {
  id: string
  name: string
  enabled: boolean
  eventKinds: AlertEventKind[]
  minSeverity: Severity
  cooldownMinutes: number
  channelIds: string[]
}

export interface AlertEventInput {
  kind: AlertEventKind
  severity: Severity
  title: string
  summary: string
  dedupKey: string
  hostName?: string
  occurredAt?: string
  metadata?: Record<string, unknown>
}

export interface AlertDeliveryRecord {
  id: string
  channelId: string
  channelName: string
  channelKind: AlertChannelKind
  ruleId: string
  eventKind: AlertEventKind
  dedupKey: string
  status: 'delivered' | 'failed' | 'deduplicated'
  attempts: number
  httpStatus?: number
  error?: string
  timestamp: string
}

export interface DispatchOptions {
  nowMs?: number
  /**
   * Replaces the default transport, which pins each connection to an address
   * the outbound policy allows. Requests still go out with `redirect: 'manual'`
   * and a deadline.
   */
  fetchImpl?: typeof fetch
  /** Deadline for one delivery attempt. */
  timeoutMs?: number
  /**
   * Replaces the default email transport, the framework mailer
   * (`mail.sendOrFail`, configured by MAIL_MAILER). It must throw when the
   * message was not accepted, because a return counts as delivered.
   */
  emailTransport?: (mail: { to: string, subject: string, text: string }) => Promise<void> | void
  maxRetries?: number
  baseDelayMs?: number
}

const CHANNELS_KEY = 'alert_channels'
const RULES_KEY = 'alert_rules'
const DELIVERIES_KEY = 'alert_deliveries'
const COOLDOWNS_KEY = 'alert_cooldowns'
/** Cooldown entries are kept at least this long, and otherwise as long as the longest rule's. */
const COOLDOWN_RECORD_MIN_MS = 24 * 60 * 60_000

const FORBIDDEN_METADATA_KEYS = new Set([
  'bytes',
  'content',
  'filebytes',
  'rawbody',
  'raw',
  'secret',
  'token',
  'apikey',
  'api_key',
  'credential',
  'password',
  'authorization',
])

function readJsonSetting<T>(key: string, fallback: T): T {
  return jsonColumn(getSettingRaw(key), fallback)
}

function writeJsonSetting(key: string, value: unknown, actor: string): void {
  setSetting(key, JSON.stringify(value), actor)
}

function defaultRules(): AlertRuleRecord[] {
  return [{
    id: 'default-critical',
    name: 'Critical detections, KEV exposures, and correlated incidents',
    enabled: true,
    eventKinds: ['detection', 'kev_exposure', 'incident', 'stale_host'],
    minSeverity: 'high',
    cooldownMinutes: 15,
    channelIds: [],
  }]
}

/** Strip forbidden secret or quarantined-file-byte fields from metadata before dispatch. */
export function sanitizeAlertMetadata(input?: Record<string, unknown>): Record<string, unknown> {
  if (!input || typeof input !== 'object')
    return {}
  const out: Record<string, unknown> = {}
  for (const [key, val] of Object.entries(input)) {
    const lower = key.toLowerCase()
    if (FORBIDDEN_METADATA_KEYS.has(lower) || lower.includes('secret') || lower.includes('token') || lower.includes('password'))
      continue
    if (val instanceof Uint8Array || Buffer.isBuffer(val))
      continue
    if (typeof val === 'string' && val.length > 512)
      out[key] = `${val.slice(0, 512)}...`
    else if (val !== null && typeof val === 'object' && !Array.isArray(val))
      out[key] = sanitizeAlertMetadata(val as Record<string, unknown>)
    else
      out[key] = val
  }
  return out
}

/** Compute `X-Guardian-Signature` (`sha256=<hex>`) over `${timestamp}.${body}`. */
export function signAlertPayload(secret: string, timestamp: string, body: string): string {
  const digest = crypto.createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')
  return `sha256=${digest}`
}

function listRawAlertChannels(): AlertChannelRecord[] {
  return readJsonSetting<AlertChannelRecord[]>(CHANNELS_KEY, [])
}

/**
 * The host of a stored destination URL, or undefined when it does not parse.
 * Slack, Discord and most webhook receivers authenticate the sender by a
 * secret in the URL path, so the path and query are never part of the
 * public view: anyone who can read a full URL can post as Guardian.
 */
function destinationHost(url: string | undefined): string | undefined {
  if (!url)
    return undefined
  try {
    return new URL(url).host || undefined
  }
  catch {
    return undefined
  }
}

function toPublicChannel(ch: AlertChannelRecord): PublicAlertChannel {
  // A channel stored before URLs were encrypted has no host of its own.
  const urlHost = ch.urlHost ?? destinationHost(ch.url)
  return {
    id: ch.id,
    name: ch.name,
    kind: ch.kind,
    enabled: ch.enabled,
    urlConfigured: Boolean(ch.url && ch.url.trim().length > 0),
    ...(urlHost ? { urlHost } : {}),
    secretConfigured: Boolean(ch.secret && ch.secret.trim().length > 0),
    ...(ch.emailTo ? { emailTo: ch.emailTo } : {}),
    createdAt: ch.createdAt,
    updatedAt: ch.updatedAt,
  }
}

export function listAlertConfig() {
  const channels = listRawAlertChannels().map(toPublicChannel)
  const rules = readJsonSetting<AlertRuleRecord[]>(RULES_KEY, defaultRules())
  const recentDeliveries = readJsonSetting<AlertDeliveryRecord[]>(DELIVERIES_KEY, []).slice(0, 50)
  return { channels, rules, recentDeliveries }
}

interface AlertChannelInput {
  id?: string
  name: string
  kind: AlertChannelKind
  enabled?: boolean
  /** Left out, the stored one is kept. */
  url?: string
  /** Left out, the stored one is kept; empty, it is removed. */
  secret?: string
  emailTo?: string
}

/** Create a channel, or change the one with the given id. */
export async function upsertAlertChannel(input: AlertChannelInput, actor: string): Promise<PublicAlertChannel> {
  const name = String(input.name ?? '').trim()
  if (!name)
    throw new HttpError(422, 'Channel name is required')
  if (input.kind !== 'webhook' && input.kind !== 'slack' && input.kind !== 'email')
    throw new HttpError(422, 'Channel kind must be webhook, slack, or email')
  const id = input.id?.trim() || `ch_${crypto.randomUUID().slice(0, 8)}`
  const stored = listRawAlertChannels().find(c => c.id === id)
  const rawUrl = input.url === undefined ? undefined : String(input.url).trim()
  if (input.kind === 'webhook' || input.kind === 'slack') {
    if (rawUrl === undefined ? !stored?.url : !rawUrl)
      throw new HttpError(422, 'Webhook or Slack channel requires a destination URL')
    if (rawUrl !== undefined)
      validateOutboundUrl(rawUrl, { fieldName: 'Alert webhook URL' })
  }
  if (input.kind === 'email') {
    const emailTo = String(input.emailTo ?? stored?.emailTo ?? '').trim()
    if (!emailTo)
      throw new HttpError(422, 'Email channel requires a recipient address')
    if (!isSingleEmailAddress(emailTo))
      throw new HttpError(422, 'Email channel recipient must be one email address')
  }

  const sealedUrl = rawUrl === undefined ? undefined : await sealSecret(rawUrl)
  const sealedSecret = input.secret === undefined ? undefined : await sealSecret(String(input.secret).trim())

  // Read again after the encryption: another change may have been saved meanwhile. Nothing from
  // here to the write waits, so none can come between.
  const channels = listRawAlertChannels()
  const now = new Date().toISOString()
  const existingIdx = channels.findIndex(c => c.id === id)
  const existing = existingIdx >= 0 ? channels[existingIdx] : undefined
  if (stored && !existing)
    throw new HttpError(404, 'Alert channel not found')

  const record: AlertChannelRecord = {
    id,
    name,
    kind: input.kind,
    enabled: input.enabled ?? existing?.enabled ?? true,
    url: sealedUrl ?? existing?.url,
    urlHost: rawUrl !== undefined ? destinationHost(rawUrl) : existing?.urlHost ?? destinationHost(existing?.url),
    secret: sealedSecret !== undefined ? (sealedSecret || undefined) : existing?.secret,
    emailTo: input.emailTo !== undefined ? input.emailTo.trim() : existing?.emailTo,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  }

  if (existingIdx >= 0)
    channels[existingIdx] = record
  else
    channels.push(record)

  writeJsonSetting(CHANNELS_KEY, channels, actor)
  recordAudit({
    actor,
    action: existing ? 'alert.channel.updated' : 'alert.channel.created',
    targetType: 'alert_channel',
    targetId: record.id,
    metadata: { name: record.name, kind: record.kind, enabled: record.enabled },
  })
  return toPublicChannel(record)
}

/**
 * Encrypt again, under the current app key, the URLs and secrets of channels stored in plaintext or
 * under a previous key. The alert sweep runs it, so a channel that never sends is covered too.
 */
export async function resealAlertChannels(): Promise<void> {
  const resealed = new Map<string, string>()
  for (const channel of listRawAlertChannels()) {
    for (const stored of [channel.url, channel.secret]) {
      // One that cannot be decrypted is left as it is: sending to the channel reports it.
      const opened = stored ? await openSecret(stored, 'alert channel').catch(() => null) : null
      if (stored && opened?.stale)
        resealed.set(stored, await sealSecret(opened.value))
    }
  }
  if (resealed.size === 0)
    return
  const channels = listRawAlertChannels().map(channel => ({
    ...channel,
    urlHost: channel.urlHost ?? destinationHost(channel.url),
    url: resealed.get(channel.url ?? '') ?? channel.url,
    secret: resealed.get(channel.secret ?? '') ?? channel.secret,
  }))
  writeJsonSetting(CHANNELS_KEY, channels, 'system:encrypt-secrets')
}

/**
 * One plain address: no display name, no list, and no whitespace or control
 * characters, which keeps a recipient from carrying extra headers.
 */
function isSingleEmailAddress(value: string): boolean {
  return value.length <= 254 && /^[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]+$/.test(value) && !/[\u0000-\u001F\u007F]/.test(value)
}

/**
 * Text for Slack, which reads `<...>` as a link, a mention (`<!channel>`, `<@U123>`) or a date,
 * and `&` as the start of an entity: escaped as Slack asks, so a signature, path or host name
 * sent by a host shows as written and cannot notify a channel or disguise a link.
 */
function slackEscape(text: string): string {
  return text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
}

/** A Slack message for an alert, with every value Guardian did not write itself escaped. */
export function slackMessage(event: Pick<AlertEventInput, 'severity' | 'title' | 'summary' | 'hostName'>): string {
  const label = `[Guardian ${event.severity.toUpperCase()}]`
  const title = slackEscape(event.title)
  const summary = slackEscape(event.summary)
  // A backtick in a host name would close the code span it is shown in.
  const host = event.hostName ? `\nHost: \`${slackEscape(event.hostName).replaceAll('`', "'")}\`` : ''
  return JSON.stringify({
    text: `${label} ${title}: ${summary}`,
    blocks: [{
      type: 'section',
      text: { type: 'mrkdwn', text: `*${label} ${title}*\n${summary}${host}` },
    }],
  })
}

async function sendAlertEmail(message: { to: string, subject: string, text: string }): Promise<void> {
  const { provider } = await mail.sendOrFail(message)
  // The log mailer accepts every message and sends none.
  if (provider === 'log')
    throw new HttpError(503, 'MAIL_MAILER is log, which writes the message to a file instead of sending it')
}

export async function updateAlertChannel(
  id: string,
  patch: { enabled?: boolean, name?: string, url?: string, secret?: string, emailTo?: string },
  actor: string,
): Promise<PublicAlertChannel> {
  const existing = listRawAlertChannels().find(c => c.id === id)
  if (!existing)
    throw new HttpError(404, 'Alert channel not found')

  return upsertAlertChannel({
    id: existing.id,
    name: patch.name ?? existing.name,
    kind: existing.kind,
    enabled: patch.enabled,
    url: patch.url,
    secret: patch.secret,
    emailTo: patch.emailTo,
  }, actor)
}

export function deleteAlertChannel(id: string, actor: string): { deleted: boolean, id: string } {
  const channels = listRawAlertChannels()
  const next = channels.filter(c => c.id !== id)
  if (next.length === channels.length)
    throw new HttpError(404, 'Alert channel not found')
  writeJsonSetting(CHANNELS_KEY, next, actor)
  recordAudit({
    actor,
    action: 'alert.channel.deleted',
    targetType: 'alert_channel',
    targetId: id,
  })
  return { deleted: true, id }
}

export function upsertAlertRule(
  input: {
    id?: string
    name: string
    enabled?: boolean
    eventKinds: AlertEventKind[]
    minSeverity: Severity
    cooldownMinutes?: number
    channelIds?: string[]
  },
  actor: string,
): AlertRuleRecord {
  const name = String(input.name ?? '').trim()
  if (!name)
    throw new HttpError(422, 'Rule name is required')
  const rules = readJsonSetting<AlertRuleRecord[]>(RULES_KEY, defaultRules())
  const id = input.id?.trim() || `rule_${crypto.randomUUID().slice(0, 8)}`
  const record: AlertRuleRecord = {
    id,
    name,
    enabled: input.enabled ?? true,
    eventKinds: input.eventKinds.length > 0 ? input.eventKinds : ['detection', 'kev_exposure', 'incident'],
    minSeverity: input.minSeverity ?? 'high',
    cooldownMinutes: Math.max(0, Math.trunc(input.cooldownMinutes ?? 15)),
    channelIds: Array.isArray(input.channelIds) ? input.channelIds : [],
  }
  const idx = rules.findIndex(r => r.id === id)
  if (idx >= 0)
    rules[idx] = record
  else
    rules.push(record)
  writeJsonSetting(RULES_KEY, rules, actor)
  recordAudit({
    actor,
    action: 'alert.rule.saved',
    targetType: 'alert_rule',
    targetId: record.id,
    metadata: { name: record.name, minSeverity: record.minSeverity, cooldownMinutes: record.cooldownMinutes },
  })
  return record
}

function appendDeliveries(entries: AlertDeliveryRecord[]): void {
  if (entries.length === 0)
    return
  const prev = readJsonSetting<AlertDeliveryRecord[]>(DELIVERIES_KEY, [])
  const combined = [...entries, ...prev].slice(0, 100)
  writeJsonSetting(DELIVERIES_KEY, combined, 'system:alerts')
}

async function deliverToChannel(
  channel: AlertChannelRecord,
  ruleId: string,
  event: AlertEventInput,
  options: DispatchOptions,
): Promise<AlertDeliveryRecord> {
  const nowMs = options.nowMs ?? Date.now()
  const timestamp = String(Math.floor(nowMs / 1000))
  const isoTime = new Date(nowMs).toISOString()
  const safeMeta = sanitizeAlertMetadata(event.metadata)
  const maxRetries = Math.max(1, options.maxRetries ?? 3)
  const baseDelayMs = options.baseDelayMs ?? 150
  const timeoutMs = options.timeoutMs ?? 5_000
  const fetchFn = options.fetchImpl ?? createPinnedFetch({
    policy: outboundPolicy(),
    timeoutMs,
    maxResponseBytes: 64 * 1024,
  })

  const payload = {
    source: 'guardian',
    kind: event.kind,
    severity: event.severity,
    title: event.title,
    summary: event.summary,
    hostName: event.hostName ?? null,
    occurredAt: event.occurredAt ?? isoTime,
    metadata: safeMeta,
  }

  let attempts = 0
  let lastError: string | undefined
  let lastStatus: number | undefined

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    attempts = attempt
    try {
      if (channel.kind === 'email') {
        // Only a transport that accepted the message makes this delivered;
        // a channel with no recipient is a failure, not a silent success.
        const to = (channel.emailTo ?? '').trim()
        if (!to) {
          lastError = 'Email channel has no recipient address'
          break
        }
        await (options.emailTransport ?? sendAlertEmail)({
          to,
          subject: `[Guardian ${event.severity.toUpperCase()}] ${event.title}`.replace(/[\r\n]+/g, ' '),
          text: `${event.summary}\n\nHost: ${event.hostName ?? 'fleet'}\nTime: ${payload.occurredAt}\nDetails: ${JSON.stringify(safeMeta)}`,
        })
        return {
          id: `del_${crypto.randomUUID().slice(0, 8)}`,
          channelId: channel.id,
          channelName: channel.name,
          channelKind: channel.kind,
          ruleId,
          eventKind: event.kind,
          dedupKey: event.dedupKey,
          status: 'delivered',
          attempts,
          timestamp: isoTime,
        }
      }

      const body = channel.kind === 'slack' ? slackMessage(event) : JSON.stringify(payload)

      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'User-Agent': 'Guardian-Alerts/1.0',
        'X-Guardian-Event': event.kind,
        'X-Guardian-Timestamp': timestamp,
      }
      if (channel.kind === 'webhook' && channel.secret) {
        const { value: secret } = await openSecret(channel.secret, `signing secret of alert channel ${channel.name}`)
        headers['X-Guardian-Signature'] = signAlertPayload(secret, timestamp, body)
      }

      const { value: url } = await openSecret(channel.url ?? '', `URL of alert channel ${channel.name}`)
      const validatedUrl = validateOutboundUrl(url, { fieldName: 'Alert webhook URL' }).toString()
      const res = await fetchFn(validatedUrl, {
        method: 'POST',
        headers,
        body,
        // A receiver that redirects could point delivery at an internal
        // address after the destination was checked, so redirects are a
        // failed delivery, never followed.
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      })
      lastStatus = res.status
      if (res.ok) {
        return {
          id: `del_${crypto.randomUUID().slice(0, 8)}`,
          channelId: channel.id,
          channelName: channel.name,
          channelKind: channel.kind,
          ruleId,
          eventKind: event.kind,
          dedupKey: event.dedupKey,
          status: 'delivered',
          attempts,
          httpStatus: res.status,
          timestamp: isoTime,
        }
      }

      if (res.status >= 300 && res.status < 400) {
        lastError = `HTTP ${res.status}: redirects are not followed`
        break
      }
      lastError = `HTTP ${res.status}`
      // Do not retry 4xx client errors (except 429 rate-limit)
      if (res.status >= 400 && res.status < 500 && res.status !== 429)
        break
    }
    catch (err) {
      lastError = err instanceof Error ? err.message : 'Network error'
      // A destination the policy refuses, or one whose URL no longer
      // validates, will not change on retry.
      if (err instanceof OutboundBlockedError || err instanceof HttpError)
        break
    }

    if (attempt < maxRetries && baseDelayMs > 0)
      await new Promise(resolve => setTimeout(resolve, baseDelayMs * (2 ** (attempt - 1))))
  }

  return {
    id: `del_${crypto.randomUUID().slice(0, 8)}`,
    channelId: channel.id,
    channelName: channel.name,
    channelKind: channel.kind,
    ruleId,
    eventKind: event.kind,
    dedupKey: event.dedupKey,
    status: 'failed',
    attempts,
    ...(lastStatus !== undefined ? { httpStatus: lastStatus } : {}),
    error: lastError ?? 'Delivery failed',
    timestamp: isoTime,
  }
}

/**
 * Evaluate active alert rules against an event, enforce per-rule deduplication cooldowns,
 * and dispatch to matching enabled channels.
 */
export async function dispatchAlertEvent(
  event: AlertEventInput,
  options: DispatchOptions = {},
): Promise<AlertDeliveryRecord[]> {
  const nowMs = options.nowMs ?? Date.now()
  const channels = listRawAlertChannels().filter(c => c.enabled)
  if (channels.length === 0)
    return []

  const rules = readJsonSetting<AlertRuleRecord[]>(RULES_KEY, defaultRules()).filter(r => r.enabled)
  const matching: Array<{ rule: AlertRuleRecord, targets: AlertChannelRecord[] }> = []
  for (const rule of rules) {
    if (!rule.eventKinds.includes(event.kind))
      continue
    if (severityRank(event.severity) < severityRank(rule.minSeverity))
      continue
    const targets = rule.channelIds.length > 0
      ? channels.filter(c => rule.channelIds.includes(c.id))
      : channels
    if (targets.length > 0)
      matching.push({ rule, targets })
  }
  if (matching.length === 0)
    return []

  // Claim each rule's cooldown before the first await. Claiming after delivering let every event
  // of a burst read the same empty cooldown and alert, each one, while the first was being sent.
  const claimed = claimCooldowns(matching.map(m => m.rule), event.dedupKey, nowMs)

  const deliveries: AlertDeliveryRecord[] = []
  for (const { rule, targets } of matching) {
    const claim = claimed.get(rule.id)
    if (!claim) {
      for (const ch of targets) {
        deliveries.push({
          id: `del_${crypto.randomUUID().slice(0, 8)}`,
          channelId: ch.id,
          channelName: ch.name,
          channelKind: ch.kind,
          ruleId: rule.id,
          eventKind: event.kind,
          dedupKey: event.dedupKey,
          status: 'deduplicated',
          attempts: 0,
          timestamp: new Date(nowMs).toISOString(),
        })
      }
      continue
    }
    const sent: AlertDeliveryRecord[] = []
    for (const ch of targets)
      sent.push(await deliverToChannel(ch, rule.id, event, options))
    deliveries.push(...sent)
    // Nothing reached anyone: give the cooldown back, so the next event is not suppressed for an
    // alert that was never seen.
    if (sent.every(d => d.status === 'failed'))
      releaseCooldown(claim)
  }

  appendDeliveries(deliveries)
  return deliveries
}

interface CooldownClaim {
  key: string
  stampedAt: number
  previous: number | undefined
}

/**
 * Take the cooldown of every rule not already in one, in one write, and drop entries whose every
 * cooldown has long run out so the record stays small. Returns the claims by rule id.
 */
function claimCooldowns(rules: AlertRuleRecord[], dedupKey: string, nowMs: number): Map<string, CooldownClaim> {
  const claims = new Map<string, CooldownClaim>()
  db.transaction(() => {
    const cooldowns = readJsonSetting<Record<string, number>>(COOLDOWNS_KEY, {})
    for (const rule of rules) {
      const key = `${rule.id}:${dedupKey}`
      const cooldownMs = rule.cooldownMinutes * 60_000
      const lastFired = cooldowns[key]
      if (cooldownMs > 0 && lastFired !== undefined && nowMs - lastFired < cooldownMs)
        continue
      claims.set(rule.id, { key, stampedAt: nowMs, previous: lastFired })
      cooldowns[key] = nowMs
    }
    const longestMs = Math.max(COOLDOWN_RECORD_MIN_MS, ...readJsonSetting<AlertRuleRecord[]>(RULES_KEY, defaultRules()).map(r => r.cooldownMinutes * 60_000))
    for (const [key, at] of Object.entries(cooldowns)) {
      if (!Number.isFinite(at) || nowMs - at > longestMs)
        delete cooldowns[key]
    }
    writeJsonSetting(COOLDOWNS_KEY, cooldowns, 'system:alerts')
  })
  return claims
}

function releaseCooldown(claim: CooldownClaim): void {
  db.transaction(() => {
    const cooldowns = readJsonSetting<Record<string, number>>(COOLDOWNS_KEY, {})
    // Another event may have claimed it since; that claim is not ours to give back.
    if (cooldowns[claim.key] !== claim.stampedAt)
      return
    if (claim.previous === undefined)
      delete cooldowns[claim.key]
    else
      cooldowns[claim.key] = claim.previous
    writeJsonSetting(COOLDOWNS_KEY, cooldowns, 'system:alerts')
  })
}

/** Send a test notification directly to a specific channel, bypassing deduplication cooldowns. */
export async function sendTestAlert(
  channelId: string,
  actor: string,
  options: DispatchOptions = {},
): Promise<AlertDeliveryRecord> {
  const channel = listRawAlertChannels().find(c => c.id === channelId)
  if (!channel)
    throw new HttpError(404, 'Alert channel not found')

  const delivery = await deliverToChannel(channel, 'manual-test', {
    kind: 'test',
    severity: 'info',
    title: 'Guardian test alert',
    summary: `Test notification triggered by ${actor} to verify channel connectivity.`,
    dedupKey: `test:${channelId}:${Date.now()}`,
    metadata: { triggeredBy: actor },
  }, { ...options, maxRetries: options.maxRetries ?? 1 })

  appendDeliveries([delivery])
  recordAudit({
    actor,
    action: 'alert.channel.tested',
    targetType: 'alert_channel',
    targetId: channel.id,
    metadata: { status: delivery.status, httpStatus: delivery.httpStatus ?? null },
  })
  return delivery
}

/** Fire-and-forget alert hook used by ingest paths so alert I/O never fails host telemetry ingest. */
export function notifyAlertSafely(event: AlertEventInput): void {
  if (listRawAlertChannels().every(c => !c.enabled))
    return
  void dispatchAlertEvent(event).catch((err) => {
    void Promise.resolve(log.error(`[alerts] ${event.kind} alert ${event.dedupKey} was not dispatched: ${err instanceof Error ? err.message : String(err)}`)).catch(() => {})
  })
}
