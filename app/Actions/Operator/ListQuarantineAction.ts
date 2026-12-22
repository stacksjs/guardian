import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listQuarantineItems } from '../../Guardian/operator/quarantine'
import { queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ListQuarantineAction',
  description: 'GET /quarantine',
  method: 'GET',

  handle(request) {
    const hostId = queryParam(request, 'hostId')
    return response.json({
      items: listQuarantineItems({
        state: queryParam(request, 'state'),
        hostId: hostId ? Number(hostId) : undefined,
      }),
    })
  },
})
