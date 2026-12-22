import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { feedKeyInfo } from '../../Guardian/feed'
import { limitPerHost } from '../../Guardian/host-api'

export default new Action({
  name: 'FeedKeyAction',
  description: 'GET /feeds/key',
  method: 'GET',

  async handle(request) {
    await limitPerHost(request, 'feeds:key')
    const key = feedKeyInfo()
    return key ? response.json(key) : response.json({ error: 'Feed signing is not configured' }, 404)
  },
})
