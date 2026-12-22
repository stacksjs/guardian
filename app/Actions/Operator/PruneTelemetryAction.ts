import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { pruneExpiredTelemetry } from '../../Guardian/retention'

export default new Action({
  name: 'PruneTelemetryAction',
  description: 'POST /retention/prune',
  method: 'POST',

  async handle(request) {
    const result = pruneExpiredTelemetry({ actor: await resolveActor(request) })
    return response.json(result)
  },
})
