/** Sending what a command found to the server, for `--report`. */
import { isReportRejected, ReportSpool, type SpoolPayload } from '@guardian/core'

export type ReportDelivery<T> =
  | { status: 'sent', result: T }
  | { status: 'queued' }
  | { status: 'failed', error: string }

/**
 * Send a report to the server, or queue it in the offline spool when the server cannot be
 * reached, so it is sent later. A report the server refuses is not queued, since sending it
 * again cannot succeed: it comes back as failed, as does one the spool cannot take.
 */
export async function deliverReport<T>(
  paths: { spoolDir: string },
  payload: SpoolPayload,
  idempotencyKey: string | undefined,
  send: () => Promise<T>,
): Promise<ReportDelivery<T>> {
  try {
    return { status: 'sent', result: await send() }
  }
  catch (err) {
    if (isReportRejected(err))
      return { status: 'failed', error: `the server refused the report: ${err.message}` }
    try {
      new ReportSpool(paths.spoolDir).enqueue(payload, idempotencyKey)
      return { status: 'queued' }
    }
    catch (spoolErr) {
      return { status: 'failed', error: spoolErr instanceof Error ? spoolErr.message : String(spoolErr) }
    }
  }
}

/** What `--json` output says about a report: sent, queued offline, or not delivered and why. */
export function deliveryData(delivery: ReportDelivery<unknown>): { status: ReportDelivery<unknown>['status'], error?: string } {
  return delivery.status === 'failed' ? { status: 'failed', error: delivery.error } : { status: delivery.status }
}

/** The line a command prints about its report, or null when it sent none. */
export function deliveryLine(delivery: ReportDelivery<unknown> | undefined): string | null {
  if (!delivery || delivery.status === 'sent')
    return null
  return delivery.status === 'queued'
    ? 'Reported:   queued offline; it is sent once the server can be reached'
    : `Reported:   not delivered: ${delivery.error}`
}

export const NOT_ENROLLED_FOR_REPORT = '--report requires an enrolled host. Run `guardian enrol <server> --token-stdin` first.'
