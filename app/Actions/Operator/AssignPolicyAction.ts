import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { assignPolicyRecord } from '../../Guardian/operator/policies'
import { idParam, OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'

export default new Action({
  name: 'AssignPolicyAction',
  description: 'POST /policies/{id}/assign',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as { targetType?: unknown, targetValue?: unknown }
    return response.json({ policy: assignPolicyRecord(idParam(request, 'Policy'), body, await resolveActor(request)) })
  },
})
