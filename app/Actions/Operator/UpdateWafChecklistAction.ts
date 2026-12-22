import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'
import { type ParanoiaLevel, updateSiteGraduationChecks } from '../../Guardian/waf-enforcement'

export default new Action({
  name: 'UpdateWafChecklistAction',
  description: 'PATCH /waf/sites/{site}/checklist',
  method: 'PATCH',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT) as {
      crsGatesPassed?: boolean
      fpRate?: number
      maxFpRate?: number
      minDetectionDays?: number
      exclusionsReviewed?: boolean
      paranoiaLevel?: ParanoiaLevel
    }
    return response.json(updateSiteGraduationChecks(
      String(request.params.site),
      body,
      await resolveActor(request),
    ))
  },
})
