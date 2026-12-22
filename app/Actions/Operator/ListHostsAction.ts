import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listHosts } from '../../Guardian/operator/hosts'

export default new Action({
  name: 'ListHostsAction',
  description: 'GET /hosts',
  method: 'GET',

  handle() {
    return response.json({ hosts: listHosts() })
  },
})
