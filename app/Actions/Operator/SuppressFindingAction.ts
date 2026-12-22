import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { suppressFinding } from '../../Guardian/operator/hosts'
import { idParam, OPERATOR_BODY_LIMIT, textField } from '../../Guardian/route-params'

export default new Action({
  name: 'SuppressFindingAction',
  description: 'POST /findings/{id}/suppress',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as Record<string, unknown>
    return response.json(suppressFinding(
      idParam(request, 'Finding'),
      { reason: textField(body, 'reason') ?? '', expiresAt: textField(body, 'expiresAt') ?? null },
      await resolveActor(request),
    ))
  },
})
