import { Action } from '@stacksjs/actions/runtime'
import { feedBlobResponse } from '../../Guardian/feed'
import { limitPerHost, requestHeader } from '../../Guardian/host-api'

export default new Action({
  name: 'FeedBlobAction',
  description: 'GET /feeds/{kind}/blob',
  method: 'GET',

  async handle(request) {
    await limitPerHost(request, 'feeds:blob')
    return feedBlobResponse(request.params?.kind, requestHeader(request, 'if-none-match'), requestHeader(request, 'if-match'))
  },
})
