import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { assignPolicyRecord } from '../../Guardian/operator/policies'
import { idParam, OPERATOR_BODY_LIMIT, readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'AssignPolicyAction',
  description: 'POST /policies/{id}/assign',
  method: 'POST',

  async handle(request) {
    const body = await readJsonObject<{ targetType?: unknown, targetValue?: unknown }>(request, OPERATOR_BODY_LIMIT)
    return response.json({ policy: assignPolicyRecord(idParam(request, 'Policy'), body, await resolveActor(request)) })
  },
})
