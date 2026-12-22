import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { recordAudit, resolveActor } from '../../Guardian/audit'
import { rotateCredential } from '../../Guardian/ingest'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'RotateHostCredentialAction',
  description: 'POST /hosts/{id}/rotate',
  method: 'POST',

  async handle(request) {
    const hostId = idParam(request, 'Host')
    const credential = rotateCredential(hostId)
    recordAudit({
      actor: await resolveActor(request),
      action: 'host.credential_rotated',
      targetType: 'host',
      targetId: hostId,
    })
    return response.json({ credential })
  },
})
