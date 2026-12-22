import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'
import { addSiteExclusion } from '../../Guardian/waf-enforcement'

export default new Action({
  name: 'AddWafExclusionAction',
  description: 'POST /waf/sites/{site}/exclusions',
  method: 'POST',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as { ruleId?: number, pathPattern?: string, reason?: string }
    return response.json(addSiteExclusion(
      String(request.params.site),
      body,
      await resolveActor(request),
    ), 201)
  },
})
