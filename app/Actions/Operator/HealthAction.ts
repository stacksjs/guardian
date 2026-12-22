import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { checkGuardianHealth } from '../../Guardian/observability'

export default new Action({
  name: 'HealthAction',
  description: 'GET /health',
  method: 'GET',

  async handle() {
    const { httpStatus, report } = await checkGuardianHealth()
    return response.json(report, httpStatus)
  },
})
