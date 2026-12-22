import { Action } from '@stacksjs/actions/runtime'
import { authenticatedUser } from '@stacksjs/auth/middleware'
import { response } from '@stacksjs/router'
import { resolveRoleAccess } from '../../Guardian/rbac'

export default new Action({
  name: 'MeAction',
  description: 'GET /me',
  method: 'GET',

  async handle(request) {
    const user = await authenticatedUser(request)
    const access = await resolveRoleAccess(user)
    return response.json({
      authenticated: Boolean(user),
      email: user?.email ?? null,
      ...access,
    })
  },
})
