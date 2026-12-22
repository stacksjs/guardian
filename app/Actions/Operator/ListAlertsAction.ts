import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listAlertConfig } from '../../Guardian/alerts'

export default new Action({
  name: 'ListAlertsAction',
  description: 'GET /alerts',
  method: 'GET',

  handle() {
    return response.json(listAlertConfig())
  },
})
