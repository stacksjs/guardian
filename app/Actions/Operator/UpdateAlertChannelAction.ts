import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { updateAlertChannel } from '../../Guardian/alerts'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT, readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'UpdateAlertChannelAction',
  description: 'PATCH /alerts/channels/{id}',
  method: 'PATCH',

  async handle(request) {
    const body = await readJsonObject<{
      enabled?: boolean
      name?: string
      url?: string
      secret?: string
      emailTo?: string
    }>(request, OPERATOR_BODY_LIMIT)
    return response.json({ channel: await updateAlertChannel(String(request.params.id), body, await resolveActor(request)) })
  },
})
