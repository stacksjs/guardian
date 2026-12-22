import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { limitPerHost, requestHost } from '../../Guardian/host-api'
import { resolveHostPolicy } from '../../Guardian/ingest'

export default new Action({
  name: 'HostPolicyAction',
  description: 'GET /hosts/policy',
  method: 'GET',

  async handle(request) {
    await limitPerHost(request, 'policy')
    return response.json(resolveHostPolicy(requestHost(request)))
  },
})
