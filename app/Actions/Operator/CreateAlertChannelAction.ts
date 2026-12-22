import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { type AlertChannelKind, upsertAlertChannel } from '../../Guardian/alerts'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'

export default new Action({
  name: 'CreateAlertChannelAction',
  description: 'POST /alerts/channels',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as {
      id?: string
      name: string
      kind: AlertChannelKind
      enabled?: boolean
      url?: string
      secret?: string
      emailTo?: string
    }
    return response.json({ channel: await upsertAlertChannel(body, await resolveActor(request)) }, 201)
  },
})
