import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { getHostDetail } from '../../Guardian/operator/hosts'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ShowHostAction',
  description: 'GET /hosts/{id}',
  method: 'GET',

  handle(request) {
    return response.json(getHostDetail(idParam(request, 'Host')))
  },
})
