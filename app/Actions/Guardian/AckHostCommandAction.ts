import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { HOST_BODY_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ackHostCommand } from '../../Guardian/ingest'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'AckHostCommandAction',
  description: 'POST /hosts/commands/{id}/ack',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'commands:ack')
    const body = await readJsonBody(request, HOST_BODY_LIMIT) as Record<string, unknown>
    return response.json(ackHostCommand(requestHost(request), idParam(request, 'Command'), body))
  },
})
