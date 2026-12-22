import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { generateCompliancePostureReport, postureReportToMarkdown } from '../../Guardian/compliance-report'
import { queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'PostureReportAction',
  description: 'GET /reports/posture',
  method: 'GET',

  handle(request) {
    const report = generateCompliancePostureReport()

    if (queryParam(request, 'format') === 'markdown') {
      return new Response(postureReportToMarkdown(report), {
        status: 200,
        headers: {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': 'attachment; filename="guardian-posture-report.md"',
        },
      })
    }

    return response.json(report)
  },
})
