import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listEnrolmentTokens } from '../../Guardian/operator/enrolment'

export default new Action({
  name: 'ListEnrolmentTokensAction',
  description: 'GET /hosts/enrolment-tokens',
  method: 'GET',

  handle() {
    return response.json({ tokens: listEnrolmentTokens() })
  },
})
