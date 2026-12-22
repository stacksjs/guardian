import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { queryParam } from '../../Guardian/route-params'
import { searchFleet } from '../../Guardian/search'

export default new Action({
  name: 'SearchAction',
  description: 'GET /search',
  method: 'GET',

  handle(request) {
    const q = queryParam(request, 'q') ?? ''
    const limit = queryParam(request, 'limit')
    return response.json(searchFleet(q, limit ? Number(limit) : 10))
  },
})
