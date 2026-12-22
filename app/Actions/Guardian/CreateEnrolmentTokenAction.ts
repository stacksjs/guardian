import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { recordAudit, resolveActor } from '../../Guardian/audit'
import { HOST_BODY_LIMIT } from '../../Guardian/host-api'
import { createEnrolmentToken, parseEnrolmentTokenRequest } from '../../Guardian/ingest'
import { readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'CreateEnrolmentTokenAction',
  description: 'POST /hosts/enrolment-tokens',
  method: 'POST',

  async handle(request) {
    // A body that is not JSON is refused rather than read as a request for the default token.
    const { label, ttlHours } = parseEnrolmentTokenRequest(await readJsonObject(request, HOST_BODY_LIMIT))
    const token = createEnrolmentToken(label, ttlHours)
    recordAudit({
      actor: await resolveActor(request),
      action: 'enrolment_token.created',
      targetType: 'enrolment_token',
      targetId: label ?? 'unlabelled',
      metadata: { ttlHours },
    })
    return response.json({ token }, 201)
  },
})
