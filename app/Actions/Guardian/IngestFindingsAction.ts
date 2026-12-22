import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { HOST_BATCH_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ingestFindings } from '../../Guardian/ingest'

export default new Action({
  name: 'IngestFindingsAction',
  description: 'POST /ingest/findings',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'ingest:findings')
    const body = await readJsonBody(request, HOST_BATCH_LIMIT) as { findings?: unknown, completedChecks?: unknown, suppressedKeys?: unknown }
    return response.json(ingestFindings(requestHost(request), body.findings, { completedChecks: body.completedChecks, suppressedKeys: body.suppressedKeys }))
  },
})
