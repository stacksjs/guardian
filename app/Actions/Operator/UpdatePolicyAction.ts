import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { updatePolicyRecord } from '../../Guardian/operator/policies'
import { idParam, OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'

export default new Action({
  name: 'UpdatePolicyAction',
  description: 'PUT /policies/{id}',
  method: 'PUT',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT)
    return response.json(updatePolicyRecord(idParam(request, 'Policy'), body, await resolveActor(request)))
  },
})
