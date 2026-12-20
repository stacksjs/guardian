/**
 * Input-time validation for outbound URLs an operator configures: alert
 * webhooks and the federated `zig-waf` controller (#58).
 *
 * This is the synchronous check run when a URL is saved. It rejects non-HTTP(S)
 * schemes, embedded credentials, cloud metadata hostnames and any IP literal
 * outside the allowed ranges. It cannot see where a hostname resolves, so it is
 * not the request-time guard: `outbound.ts` resolves and pins every connection.
 *
 * Private, loopback, CGNAT and ULA ranges are refused unless the caller allows
 * them (`allowPrivateNetworks`, for an internal controller) or the operator set
 * `GUARDIAN_ALLOW_PRIVATE_WEBHOOKS=true` for webhooks on an internal network.
 * Link-local, metadata, multicast and reserved ranges are refused always.
 */
import { HttpError } from '@stacksjs/error-handling'
import { classifyIp, type OutboundPolicy } from './outbound'

export interface OutboundUrlOptions {
  /** Allow loopback and private ranges (link-local, metadata and reserved remain blocked). */
  allowPrivateNetworks?: boolean
  fieldName?: string
}

const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'metadata.aws.internal',
  'instance-data',
])

/** The deployment-wide default for webhook destinations on private networks. */
export function privateWebhooksAllowed(): boolean {
  return process.env.GUARDIAN_ALLOW_PRIVATE_WEBHOOKS === 'true'
}

/** The request-time policy matching `options`, for `createPinnedFetch`. */
export function outboundPolicy(options: OutboundUrlOptions = {}): OutboundPolicy {
  return { allowPrivateNetworks: options.allowPrivateNetworks ?? privateWebhooksAllowed() }
}

function normalizeHost(rawHost: string): string {
  let host = rawHost.trim().toLowerCase()
  if (host.startsWith('[') && host.endsWith(']'))
    host = host.slice(1, -1)
  while (host.endsWith('.'))
    host = host.slice(0, -1)
  return host
}

/** Whether a URL's host is this machine: `localhost`, a `.localhost` name, 127.0.0.0/8 or ::1. */
export function isLoopbackHost(rawHost: string): boolean {
  const host = normalizeHost(rawHost)
  return host === 'localhost' || host.endsWith('.localhost') || /^127(?:\.\d{1,3}){3}$/.test(host) || host === '::1'
}

export function validateOutboundUrl(rawUrl: string, options: OutboundUrlOptions = {}): URL {
  const field = options.fieldName ?? 'URL'
  const trimmed = String(rawUrl ?? '').trim()
  if (!trimmed)
    throw new HttpError(422, `${field} is required`)

  let parsed: URL
  try {
    parsed = new URL(trimmed)
  }
  catch {
    throw new HttpError(422, `${field} is not a valid URL`)
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')
    throw new HttpError(422, `${field} must use http:// or https://`)

  if (parsed.username || parsed.password)
    throw new HttpError(422, `${field} must not embed credentials`)

  const host = normalizeHost(parsed.hostname)
  if (!host)
    throw new HttpError(422, `${field} must specify a hostname`)

  if (BLOCKED_METADATA_HOSTS.has(host))
    throw new HttpError(422, `${field} targets a blocked cloud metadata endpoint`)

  const allowPrivate = outboundPolicy(options).allowPrivateNetworks
  const literal = classifyIp(host)
  if (literal === 'blocked')
    throw new HttpError(422, `${field} targets a link-local, metadata, multicast or reserved address`)
  if (literal === 'private' && !allowPrivate)
    throw new HttpError(422, `${field} targets a private or loopback IP address`)
  if (!literal && !allowPrivate && (host === 'localhost' || host.endsWith('.localhost')))
    throw new HttpError(422, `${field} targets a private or loopback hostname`)

  return parsed
}
