import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { getOverviewData } from '../../Guardian/operator/overview'

export default new Action({
  name: 'OverviewAction',
  description: 'GET /overview',
  method: 'GET',

  handle() {
    return response.json(getOverviewData())
  },
})
