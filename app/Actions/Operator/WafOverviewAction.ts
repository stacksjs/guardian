import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { getWafOverview } from '../../Guardian/operator/waf'
import { queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'WafOverviewAction',
  description: 'GET /waf/overview',
  method: 'GET',

  handle(request) {
    return response.json(getWafOverview({ site: queryParam(request, 'site') }))
  },
})
