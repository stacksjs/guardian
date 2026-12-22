import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { HOST_BODY_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { heartbeat } from '../../Guardian/ingest'

export default new Action({
  name: 'HeartbeatAction',
  description: 'POST /ingest/heartbeat',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'heartbeat')
    const result = heartbeat(requestHost(request), await readJsonBody(request, HOST_BODY_LIMIT) as Record<string, unknown>)
    return response.json({ ok: true, pendingCommands: result.pendingCommands })
  },
})
