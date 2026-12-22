import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { updateAlertChannel } from '../../Guardian/alerts'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'

export default new Action({
  name: 'UpdateAlertChannelAction',
  description: 'PATCH /alerts/channels/{id}',
  method: 'PATCH',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as {
      enabled?: boolean
      name?: string
      url?: string
      secret?: string
      emailTo?: string
    }
    return response.json({ channel: await updateAlertChannel(String(request.params.id), body, await resolveActor(request)) })
  },
})
