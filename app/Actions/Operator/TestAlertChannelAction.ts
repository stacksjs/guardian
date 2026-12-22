import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { sendTestAlert } from '../../Guardian/alerts'
import { resolveActor } from '../../Guardian/audit'

export default new Action({
  name: 'TestAlertChannelAction',
  description: 'POST /alerts/channels/{id}/test',
  method: 'POST',

  async handle(request) {
    const delivery = await sendTestAlert(String(request.params.id), await resolveActor(request))
    return response.json({ delivery })
  },
})
