import { config } from '@stacksjs/config'
import { hasAnyRole } from '@stacksjs/auth/rbac'

export type GuardianRole = 'operator' | 'auditor' | 'viewer' | 'none'

export interface RoleAccess {
  role: GuardianRole
  isOperator: boolean
  isViewer: boolean
  canMutate: boolean
}

export const READ_ONLY_ROLES = ['viewer', 'auditor'] as const

export async function resolveRoleAccess(user: unknown): Promise<RoleAccess> {
  if (!user)
    return { role: 'none', isOperator: false, isViewer: false, canMutate: false }

  const adminRole = config.auth?.adminRole
  const guard = adminRole && typeof adminRole === 'object' ? (adminRole.guard ?? 'web') : 'web'
  const adminName = adminRole && typeof adminRole === 'object' ? (adminRole.name ?? 'admin') : 'admin'

  if (adminRole !== false && await hasAnyRole(user as any, [adminName], guard))
    return { role: 'operator', isOperator: true, isViewer: true, canMutate: true }

  if (await hasAnyRole(user as any, ['auditor'], guard))
    return { role: 'auditor', isOperator: false, isViewer: true, canMutate: false }

  if (await hasAnyRole(user as any, ['viewer'], guard))
    return { role: 'viewer', isOperator: false, isViewer: true, canMutate: false }

  return { role: 'none', isOperator: false, isViewer: false, canMutate: false }
}
