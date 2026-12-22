import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listSignatureFeeds } from '../../Guardian/operator/feeds'

export default new Action({
  name: 'ListFeedsAction',
  description: 'GET /feeds',
  method: 'GET',

  handle() {
    return response.json(listSignatureFeeds())
  },
})
