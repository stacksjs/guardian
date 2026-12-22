import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readTextBody } from '@stacksjs/router/body'
import { HOST_BATCH_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ingestWafEvents, parseOcsf, parseWafEvents } from '../../Guardian/ingest'
import { readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'IngestWafEventsAction',
  description: 'POST /ingest/waf',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'ingest:waf')
    const type = String(request.headers?.get?.('content-type') ?? '')

    if (type.includes('ndjson')) {
      const { events, skipped } = parseOcsf(await readTextBody(request, HOST_BATCH_LIMIT))
      return response.json({ ...ingestWafEvents(requestHost(request), events), skipped })
    }

    const body = await readJsonObject<{ events?: unknown }>(request, HOST_BATCH_LIMIT)
    return response.json(ingestWafEvents(requestHost(request), parseWafEvents(body.events)))
  },
})
