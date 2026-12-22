import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { removeHost } from '../../Guardian/operator/hosts'
import { idParam, OPERATOR_BODY_LIMIT, readOptionalJsonBody, textField } from '../../Guardian/route-params'

export default new Action({
  name: 'RemoveHostAction',
  description: 'DELETE /hosts/{id}',
  method: 'DELETE',

  async handle(request) {
    const body = await readOptionalJsonBody(request, OPERATOR_BODY_LIMIT)
    return response.json(removeHost(idParam(request, 'Host'), await resolveActor(request), textField(body, 'reason')))
  },
})
