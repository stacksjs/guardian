import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { type AlertChannelKind, upsertAlertChannel } from '../../Guardian/alerts'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT, readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'CreateAlertChannelAction',
  description: 'POST /alerts/channels',
  method: 'POST',

  async handle(request) {
    const body = await readJsonObject<{
      id?: string
      name: string
      kind: AlertChannelKind
      enabled?: boolean
      url?: string
      secret?: string
      emailTo?: string
    }>(request, OPERATOR_BODY_LIMIT)
    return response.json({ channel: await upsertAlertChannel(body, await resolveActor(request)) }, 201)
  },
})
