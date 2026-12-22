import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { HOST_BATCH_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ingestCveExposure } from '../../Guardian/ingest'

export default new Action({
  name: 'IngestCveAction',
  description: 'POST /ingest/cve',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'ingest:cve')
    return response.json(ingestCveExposure(requestHost(request), await readJsonBody(request, HOST_BATCH_LIMIT) as Record<string, unknown>))
  },
})
