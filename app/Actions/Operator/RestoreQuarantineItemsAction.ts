import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { queueQuarantineAction } from '../../Guardian/operator/quarantine'
import { OPERATOR_BODY_LIMIT, textField } from '../../Guardian/route-params'

export default new Action({
  name: 'RestoreQuarantineItemsAction',
  description: 'POST /quarantine/restore',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as {
      ids?: number[]
      confirmed?: boolean
      expectedCount?: number
      overrideSignature?: boolean
    }
    return response.json(queueQuarantineAction({
      action: 'restore',
      ids: Array.isArray(body.ids) ? body.ids.map(Number) : [],
      confirmed: body.confirmed === true,
      expectedCount: Number(body.expectedCount ?? -1),
      overrideSignature: body.overrideSignature === true,
      reason: textField(body, 'reason'),
      actor: await resolveActor(request),
    }))
  },
})
