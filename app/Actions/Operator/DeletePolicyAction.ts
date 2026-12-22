import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { deletePolicyRecord } from '../../Guardian/operator/policies'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'DeletePolicyAction',
  description: 'DELETE /policies/{id}',
  method: 'DELETE',

  async handle(request) {
    return response.json(deletePolicyRecord(idParam(request, 'Policy'), await resolveActor(request)))
  },
})
