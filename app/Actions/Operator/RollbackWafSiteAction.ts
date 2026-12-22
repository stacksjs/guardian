import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT, textField } from '../../Guardian/route-params'
import { rollbackSiteToDetection } from '../../Guardian/waf-enforcement'

export default new Action({
  name: 'RollbackWafSiteAction',
  description: 'POST /waf/sites/{site}/rollback',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as Record<string, unknown>
    return response.json(rollbackSiteToDetection(
      String(request.params.site),
      await resolveActor(request),
      textField(body, 'reason') ?? '',
    ))
  },
})
