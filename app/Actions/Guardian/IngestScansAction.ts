import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { HOST_BATCH_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ingestScans } from '../../Guardian/ingest'

export default new Action({
  name: 'IngestScansAction',
  description: 'POST /ingest/scans',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'ingest:scans')
    const body = await readJsonBody(request, HOST_BATCH_LIMIT) as { scans?: unknown }
    return response.json(ingestScans(requestHost(request), body.scans))
  },
})
