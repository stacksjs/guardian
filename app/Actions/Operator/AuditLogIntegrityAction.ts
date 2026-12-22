import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { computeAuditLogIntegrity } from '../../Guardian/security-headers'

export default new Action({
  name: 'AuditLogIntegrityAction',
  description: 'GET /audit-logs/integrity',
  method: 'GET',

  handle() {
    return response.json(computeAuditLogIntegrity())
  },
})
