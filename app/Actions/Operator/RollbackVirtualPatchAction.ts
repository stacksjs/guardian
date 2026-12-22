import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { idParam, OPERATOR_BODY_LIMIT, readJsonObject } from '../../Guardian/route-params'
import { rollbackVirtualPatch } from '../../Guardian/virtual-patch'

export default new Action({
  name: 'RollbackVirtualPatchAction',
  description: 'POST /virtual-patches/{id}/rollback',
  method: 'POST',

  async handle(request) {
    const body = await readJsonObject<{ reason?: unknown }>(request, OPERATOR_BODY_LIMIT)
    return response.json(await rollbackVirtualPatch(idParam(request, 'Virtual patch'), await resolveActor(request), body?.reason))
  },
})
