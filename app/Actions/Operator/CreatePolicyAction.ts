import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { createPolicyRecord } from '../../Guardian/operator/policies'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'

export default new Action({
  name: 'CreatePolicyAction',
  description: 'POST /policies',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT)
    return response.json({ policy: createPolicyRecord(body, await resolveActor(request)) }, 201)
  },
})
