import { Action } from '@stacksjs/actions/runtime'
import { openAuditArchive, writeAuditLogsArchive } from '../../Guardian/retention'
import { queryParam } from '../../Guardian/route-params'
import { applySecurityHeaders } from '../../Guardian/security-headers'

export default new Action({
  name: 'AuditLogArchiveAction',
  description: 'GET /audit-logs/archive',
  method: 'GET',

  handle(request) {
    const archive = writeAuditLogsArchive({ before: queryParam(request, 'before') })
    return new Response(openAuditArchive(archive), {
      status: 200,
      headers: applySecurityHeaders({
        'Content-Type': 'application/x-ndjson; charset=utf-8',
        'Content-Disposition': 'attachment; filename="guardian-audit-logs.ndjson"',
        'Cache-Control': 'no-store',
        'X-Guardian-Record-Count': String(archive.count),
        'X-Guardian-Archive-SHA256': archive.sha256,
      }),
    })
  },
})
