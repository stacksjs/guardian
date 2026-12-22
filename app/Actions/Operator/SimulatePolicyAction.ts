import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { readPolicySimulationInput, simulatePolicyEvaluation } from '../../Guardian/compliance-report'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'

export default new Action({
  name: 'SimulatePolicyAction',
  description: 'POST /policies/simulate',
  method: 'POST',

  async handle(request) {
    const input = readPolicySimulationInput(await readJsonBody(request, OPERATOR_BODY_LIMIT))
    return response.json(simulatePolicyEvaluation(input))
  },
})
