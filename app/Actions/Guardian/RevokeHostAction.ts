import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { recordAudit, resolveActor } from '../../Guardian/audit'
import { revokeHost } from '../../Guardian/ingest'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'RevokeHostAction',
  description: 'POST /hosts/{id}/revoke',
  method: 'POST',

  async handle(request) {
    const hostId = idParam(request, 'Host')
    revokeHost(hostId)
    recordAudit({
      actor: await resolveActor(request),
      action: 'host.revoked',
      targetType: 'host',
      targetId: hostId,
    })
    return response.json({ revoked: true })
  },
})
