import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listFederatedNodes } from '../../Guardian/waf-federation'

export default new Action({
  name: 'ListWafFleetAction',
  description: 'GET /waf/fleet',
  method: 'GET',

  async handle() {
    return response.json(await listFederatedNodes())
  },
})
