import { Action } from '@stacksjs/actions/runtime'
import { HttpError } from '@stacksjs/error-handling'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'
import { proposeVirtualPatchesForHost } from '../../Guardian/virtual-patch'

export default new Action({
  name: 'ProposeVirtualPatchesAction',
  description: 'POST /cves/propose-patches',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as { hostId?: unknown }
    if (!Number.isSafeInteger(body?.hostId) || (body.hostId as number) < 1)
      throw new HttpError(422, 'hostId must be a whole number of at least 1')

    const patches = proposeVirtualPatchesForHost(body.hostId as number)
    return response.json({ patches }, 201)
  },
})
