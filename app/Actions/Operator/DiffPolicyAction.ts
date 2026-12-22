import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { diffPolicyRecord } from '../../Guardian/operator/policies'
import { idParam, OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'

export default new Action({
  name: 'DiffPolicyAction',
  description: 'POST /policies/{id}/diff',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT)
    return response.json(diffPolicyRecord(idParam(request, 'Policy'), body))
  },
})
