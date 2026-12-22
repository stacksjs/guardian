import type { EnrolInput } from '../../Guardian/ingest'
import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { HOST_BODY_LIMIT } from '../../Guardian/host-api'
import { enrolHost } from '../../Guardian/ingest'
import { readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'EnrolHostAction',
  description: 'POST /hosts/enrol',
  method: 'POST',

  async handle(request) {
    return response.json(enrolHost(await readJsonObject<EnrolInput>(request, HOST_BODY_LIMIT)), 201)
  },
})
