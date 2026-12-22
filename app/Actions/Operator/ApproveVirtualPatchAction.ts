import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { idParam, OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'
import { approveVirtualPatch } from '../../Guardian/virtual-patch'

export default new Action({
  name: 'ApproveVirtualPatchAction',
  description: 'POST /virtual-patches/{id}/approve',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as { reason?: unknown }
    return response.json(await approveVirtualPatch(idParam(request, 'Virtual patch'), await resolveActor(request), body?.reason))
  },
})
