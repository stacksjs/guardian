import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { sweepSecurityAlerts } from '../../Guardian/alert-sweeper'
import { recordAudit, resolveActor } from '../../Guardian/audit'

export default new Action({
  name: 'SweepAlertsAction',
  description: 'POST /alerts/sweep',
  method: 'POST',

  async handle(request) {
    const actor = await resolveActor(request)
    const summary = await sweepSecurityAlerts()
    recordAudit({
      actor,
      action: 'alerts.sweep.triggered',
      targetType: 'alerts',
      targetId: 'sweeper',
      metadata: {
        staleHostsFound: summary.staleHostsFound,
        incidentsEvaluated: summary.incidentsEvaluated,
        deliveries: summary.deliveries.length,
      },
    })
    return response.json(summary)
  },
})
