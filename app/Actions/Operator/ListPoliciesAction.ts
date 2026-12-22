import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listPoliciesWithAssignments } from '../../Guardian/operator/policies'

export default new Action({
  name: 'ListPoliciesAction',
  description: 'GET /policies',
  method: 'GET',

  handle() {
    return response.json({ policies: listPoliciesWithAssignments() })
  },
})
