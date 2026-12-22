import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { positiveIntParam, queryParam } from '../../Guardian/route-params'
import { searchFleet } from '../../Guardian/search'

export default new Action({
  name: 'SearchAction',
  description: 'GET /search',
  method: 'GET',

  handle(request) {
    const q = queryParam(request, 'q') ?? ''
    return response.json(searchFleet(q, positiveIntParam(request, 'limit')))
  },
})
