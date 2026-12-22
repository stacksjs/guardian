import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { HOST_BATCH_LIMIT, limitPerHost, requestHost } from '../../Guardian/host-api'
import { ingestFindings } from '../../Guardian/ingest'
import { readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'IngestFindingsAction',
  description: 'POST /ingest/findings',
  method: 'POST',

  async handle(request) {
    await limitPerHost(request, 'ingest:findings')
    const body = await readJsonObject<{ findings?: unknown, completedChecks?: unknown, suppressedKeys?: unknown, ageSeconds?: unknown }>(request, HOST_BATCH_LIMIT)
    return response.json(ingestFindings(requestHost(request), body.findings, { completedChecks: body.completedChecks, suppressedKeys: body.suppressedKeys, ageSeconds: body.ageSeconds }))
  },
})
