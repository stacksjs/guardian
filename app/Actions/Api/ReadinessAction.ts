import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { checkGuardianReadiness } from '../../Guardian/observability'

export default new Action({
  name: 'ReadinessAction',
  description: 'GET /health',
  method: 'GET',

  async handle() {
    const { httpStatus, report } = await checkGuardianReadiness()
    return response.json(report, httpStatus)
  },
})
