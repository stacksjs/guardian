import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { getSettingsSnapshot } from '../../Guardian/settings'

export default new Action({
  name: 'ShowSettingsAction',
  description: 'GET /settings',
  method: 'GET',

  handle() {
    return response.json(getSettingsSnapshot())
  },
})
