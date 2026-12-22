import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listHostCommands } from '../../Guardian/operator/hosts'
import { idParam, positiveIntParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ListHostCommandsAction',
  description: 'GET /hosts/{id}/commands',
  method: 'GET',

  handle(request) {
    return response.json({
      commands: listHostCommands(idParam(request, 'Host'), positiveIntParam(request, 'limit') ?? 30),
    })
  },
})
