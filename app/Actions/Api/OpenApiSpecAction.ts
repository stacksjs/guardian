import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { buildGuardianOpenApiSpec } from '../../Guardian/openapi'

export default new Action({
  name: 'OpenApiSpecAction',
  description: 'GET /openapi.json',
  method: 'GET',

  handle() {
    return response.json(buildGuardianOpenApiSpec())
  },
})
