import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { unassignPolicyRecord } from '../../Guardian/operator/policies'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'UnassignPolicyAction',
  description: 'DELETE /policies/{id}/assignments/{assignmentId}',
  method: 'DELETE',

  async handle(request) {
    return response.json({ policy: unassignPolicyRecord(idParam(request, 'Policy'), idParam(request, 'Assignment', 'assignmentId'), await resolveActor(request)) })
  },
})
