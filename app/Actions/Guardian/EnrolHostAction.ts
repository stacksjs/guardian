import type { EnrolInput } from '../../Guardian/ingest'
import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { HOST_BODY_LIMIT } from '../../Guardian/host-api'
import { enrolHost } from '../../Guardian/ingest'

export default new Action({
  name: 'EnrolHostAction',
  description: 'POST /hosts/enrol',
  method: 'POST',

  async handle(request) {
    return response.json(enrolHost(await readJsonBody(request, HOST_BODY_LIMIT) as EnrolInput), 201)
  },
})
