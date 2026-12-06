import { Job } from '@stacksjs/queue'
import { pruneExpiredTelemetry } from '../Guardian/retention'

/**
 * Nightly telemetry retention pruning job (#55).
 *
 * Deletes expired `waf_events`, `detections`, `scans`, and completed `host_commands` in
 * bounded batches while preserving active held quarantine detections and immutable `audit_logs`.
 * Scheduled in `app/Scheduler.ts` on one server without overlapping.
 */
export default new Job({
  name: 'PruneTelemetry',
  description: 'Prune expired high-volume Guardian telemetry in bounded batches while preserving audit logs',

  handle: async (): Promise<Record<string, unknown>> => {
    return pruneExpiredTelemetry({ actor: 'scheduler:PruneTelemetry' }) as unknown as Record<string, unknown>
  },
})
