import { Job } from '@stacksjs/queue'
import { sweepSecurityAlerts } from '../Guardian/alert-sweeper'

/**
 * Periodic security alert sweeper (#59).
 *
 * Detects stale active hosts and newly correlated cross-engine incidents and dispatches
 * deduplicated notifications through configured Guardian alert channels.
 */
export default new Job({
  name: 'SweepSecurityAlerts',
  description: 'Evaluate stale hosts and correlated incidents and dispatch security alerts',

  handle: async (): Promise<Record<string, unknown>> => {
    const summary = await sweepSecurityAlerts()
    return {
      checkedAt: summary.checkedAt,
      staleHostsFound: summary.staleHostsFound,
      incidentsEvaluated: summary.incidentsEvaluated,
      deliveriesCount: summary.deliveries.length,
    }
  },
})
