import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { quarantinePage } from '../../Guardian/operator/quarantine'
import { positiveIntParam, queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ListQuarantineAction',
  description: 'GET /quarantine',
  method: 'GET',

  handle(request) {
    return response.json(quarantinePage({
      state: queryParam(request, 'state'),
      hostId: positiveIntParam(request, 'hostId'),
    }, {
      limit: positiveIntParam(request, 'limit'),
      before: positiveIntParam(request, 'before'),
    }))
  },
})
