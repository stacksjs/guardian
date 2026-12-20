import { describe, expect, it } from 'bun:test'
import { DASHBOARD_ROUTE_GROUPS, resolveDashboardAccess } from '@stacksjs/router'
import { config } from '@stacksjs/config'
import dashboard from '../../config/dashboard'

describe('framework dashboard route groups', () => {
  const adminRole = config.auth?.adminRole
  const operatorRole = adminRole && typeof adminRole === 'object' ? (adminRole.name ?? 'admin') : 'admin'

  it('names every group the framework registers, so none falls back to a looser default', () => {
    const access = resolveDashboardAccess(dashboard.access)
    expect(access.unknown).toEqual([])
    expect([...access.roles.keys()].sort()).toEqual([...DASHBOARD_ROUTE_GROUPS].sort())
  })

  it('admits only Guardian operators to each group', () => {
    const access = resolveDashboardAccess(dashboard.access)
    for (const group of DASHBOARD_ROUTE_GROUPS)
      expect({ group, roles: access.roles.get(group) }).toEqual({ group, roles: [operatorRole] })
  })
})
