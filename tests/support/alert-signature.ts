import { createHmac, timingSafeEqual } from 'node:crypto'

/**
 * Check `X-Guardian-Signature` the way a webhook receiver does, from the documented format alone:
 * `sha256=<hex>`, an HMAC-SHA256 over `${timestamp}.${body}`.
 */
export function verifyAlertSignature(secret: string, timestamp: string, body: string, signatureHeader: string): boolean {
  const expected = Buffer.from(`sha256=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`)
  const given = Buffer.from(signatureHeader)
  return expected.length === given.length && timingSafeEqual(expected, given)
}
