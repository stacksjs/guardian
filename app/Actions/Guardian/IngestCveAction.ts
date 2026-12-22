import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { HOST_BATCH_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ingestCveExposure } from '../../Guardian/ingest'
import { readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'IngestCveAction',
  description: 'POST /ingest/cve',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'ingest:cve')
    return response.json(ingestCveExposure(requestHost(request), await readJsonObject(request, HOST_BATCH_LIMIT)))
  },
})
