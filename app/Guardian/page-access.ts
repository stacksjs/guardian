/**
 * What the visitor rendering a dashboard page may do.
 *
 * Every dashboard page declares the `auth` and `viewer` page middleware, so by the time its
 * server script runs the visitor is signed in with a Guardian role. That middleware does not hand
 * the user to the script, so this reads the same cookies it validated, in the same order: the
 * access-token cookie, then a `session_id`. The role decides which controls the page offers; the
 * API still decides what is allowed, on every request.
 */
import { Auth, authCookieName, sessionUser } from '@stacksjs/auth'
import { useRequestEvent } from '@stacksjs/config'
import { type RoleAccess, resolveRoleAccess } from './rbac'

async function signedInUser(cookies: Record<string, string>): Promise<unknown> {
  const token = cookies[authCookieName()]
  try {
    if (token)
      return await Auth.getUserFromToken(token)
    if (cookies.session_id)
      return await sessionUser(cookies.session_id)
  }
  catch {
    // A malformed or revoked credential is no user, as it is to the page middleware.
  }
  return undefined
}

/** The visitor's role, or no role at all outside a request or for a visitor who is not signed in. */
export async function pageAccess(): Promise<RoleAccess> {
  return resolveRoleAccess(await signedInUser(useRequestEvent().cookies))
}
