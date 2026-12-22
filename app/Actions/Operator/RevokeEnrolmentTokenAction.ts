import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { revokeEnrolmentToken } from '../../Guardian/operator/enrolment'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'RevokeEnrolmentTokenAction',
  description: 'DELETE /hosts/enrolment-tokens/{id}',
  method: 'DELETE',

  async handle(request) {
    return response.json(revokeEnrolmentToken(idParam(request, 'Enrolment token'), await resolveActor(request)))
  },
})
