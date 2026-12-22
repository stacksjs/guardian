import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { unsuppressFinding } from '../../Guardian/operator/hosts'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'UnsuppressFindingAction',
  description: 'POST /findings/{id}/unsuppress',
  method: 'POST',

  async handle(request) {
    return response.json(unsuppressFinding(idParam(request, 'Finding'), await resolveActor(request)))
  },
})
