import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { HOST_BODY_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ackHostCommand } from '../../Guardian/ingest'
import { idParam, readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'AckHostCommandAction',
  description: 'POST /hosts/commands/{id}/ack',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'commands:ack')
    const body = await readJsonObject(request, HOST_BODY_LIMIT)
    return response.json(ackHostCommand(requestHost(request), idParam(request, 'Command'), body))
  },
})
