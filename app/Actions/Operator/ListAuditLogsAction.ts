import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { listAuditLogs } from '../../Guardian/audit'
import { queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ListAuditLogsAction',
  description: 'GET /audit-logs',
  method: 'GET',

  handle(request) {
    const limit = queryParam(request, 'limit')
    return response.json({
      logs: listAuditLogs({
        action: queryParam(request, 'action'),
        targetType: queryParam(request, 'targetType'),
        limit: limit ? Number(limit) : 100,
      }),
    })
  },
})
