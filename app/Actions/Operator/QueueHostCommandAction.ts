import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { queueRemoteHostCommand } from '../../Guardian/operator/hosts'
import { idParam, OPERATOR_BODY_LIMIT, textField } from '../../Guardian/route-params'

export default new Action({
  name: 'QueueHostCommandAction',
  description: 'POST /hosts/{id}/commands',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as {
      kind?: 'scan_now' | 'feed_update' | 'policy_sync'
      payload?: Record<string, unknown>
    }
    const command = queueRemoteHostCommand(
      idParam(request, 'Host'),
      {
        kind: body.kind as 'scan_now' | 'feed_update' | 'policy_sync',
        payload: body.payload,
        reason: textField(body, 'reason'),
      },
      await resolveActor(request),
    )
    return response.json({ command }, 201)
  },
})
