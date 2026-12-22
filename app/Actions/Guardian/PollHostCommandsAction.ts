import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { limitPerHost, requestHost } from '../../Guardian/host-api'
import { pollHostCommands } from '../../Guardian/ingest'

export default new Action({
  name: 'PollHostCommandsAction',
  description: 'GET /hosts/commands',
  method: 'GET',

  async handle(request) {
    await limitPerHost(request, 'commands')
    return response.json({ commands: pollHostCommands(requestHost(request)) })
  },
})
