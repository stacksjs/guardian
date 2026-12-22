import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { HOST_BATCH_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ingestScans } from '../../Guardian/ingest'
import { readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'IngestScansAction',
  description: 'POST /ingest/scans',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'ingest:scans')
    const body = await readJsonObject<{ scans?: unknown }>(request, HOST_BATCH_LIMIT)
    return response.json(ingestScans(requestHost(request), body.scans))
  },
})
