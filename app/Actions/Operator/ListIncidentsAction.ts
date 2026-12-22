import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { incidentsToStixBundle } from '../../../packages/core/src/export'
import { buildCorrelatedIncidents } from '../../Guardian/correlation'
import { queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ListIncidentsAction',
  description: 'GET /incidents',
  method: 'GET',

  handle(request) {
    const win = queryParam(request, 'windowMinutes')
    const incidents = buildCorrelatedIncidents(win ? Number(win) : undefined)

    if (queryParam(request, 'format') === 'stix') {
      return response.json(incidentsToStixBundle(incidents), {
        pretty: true,
        headers: {
          'Content-Type': 'application/stix+json; version=2.1; charset=utf-8',
          'Content-Disposition': 'attachment; filename="guardian-incidents.stix.json"',
        },
      })
    }

    return response.json({ incidents })
  },
})
