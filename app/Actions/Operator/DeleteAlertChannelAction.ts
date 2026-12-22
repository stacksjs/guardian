import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { deleteAlertChannel } from '../../Guardian/alerts'
import { resolveActor } from '../../Guardian/audit'

export default new Action({
  name: 'DeleteAlertChannelAction',
  description: 'DELETE /alerts/channels/{id}',
  method: 'DELETE',

  async handle(request) {
    return response.json(deleteAlertChannel(String(request.params.id), await resolveActor(request)))
  },
})
