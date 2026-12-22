import { Action } from '@stacksjs/actions/runtime'
import { renderPrometheusMetrics } from '../../Guardian/observability'

export default new Action({
  name: 'MetricsAction',
  description: 'GET /metrics',
  method: 'GET',

  handle() {
    return new Response(renderPrometheusMetrics(), {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    })
  },
})
