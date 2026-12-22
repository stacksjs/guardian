import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT, readJsonObject } from '../../Guardian/route-params'
import { addSiteExclusion } from '../../Guardian/waf-enforcement'

export default new Action({
  name: 'AddWafExclusionAction',
  description: 'POST /waf/sites/{site}/exclusions',
  method: 'POST',

  async handle(request) {
    const body = await readJsonObject<{ ruleId?: number, pathPattern?: string, reason?: string }>(request, OPERATOR_BODY_LIMIT)
    return response.json(addSiteExclusion(
      String(request.params.site),
      body,
      await resolveActor(request),
    ), 201)
  },
})
