import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { HOST_BODY_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { heartbeat } from '../../Guardian/ingest'
import { readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'HeartbeatAction',
  description: 'POST /ingest/heartbeat',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'heartbeat')
    const result = heartbeat(requestHost(request), await readJsonObject(request, HOST_BODY_LIMIT))
    return response.json({ ok: true, pendingCommands: result.pendingCommands })
  },
})
