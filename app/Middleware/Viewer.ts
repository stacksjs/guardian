import { authenticatedUser } from '@stacksjs/auth/middleware'
import { HttpError } from '@stacksjs/error-handling'
import { Middleware } from '@stacksjs/router'
import { resolveRoleAccess } from '../Guardian/rbac'

/**
 * Admits read-only Guardian analysts and compliance auditors (`viewer` or `auditor` role),
 * as well as full Guardian operators.
 *
 * Pair after `auth` on read-only `/api/operator/*` GET routes. Mutating routes and
 * secret-bearing endpoints must remain guarded by `Operator`.
 */
export default new Middleware({
  name: 'Viewer',
  priority: 3,

  async handle(request: any) {
    const user = await authenticatedUser(request)
    if (!user)
      throw new HttpError(401, 'Unauthenticated.')

    const access = await resolveRoleAccess(user)
    if (!access.isViewer)
      throw new HttpError(403, 'Viewer, auditor, or operator role required.')
  },
})
