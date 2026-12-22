import { Action } from '@stacksjs/actions/runtime'
import { feedManifestResponse } from '../../Guardian/feed'
import { limitPerHost, requestHeader } from '../../Guardian/host-api'

export default new Action({
  name: 'FeedManifestAction',
  description: 'GET /feeds/{kind}/manifest',
  method: 'GET',

  async handle(request) {
    await limitPerHost(request, 'feeds:manifest')
    return feedManifestResponse(request.params?.kind, requestHeader(request, 'if-none-match'))
  },
})
