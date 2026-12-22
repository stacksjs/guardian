import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { detectionsToSarif } from '../../../packages/core/src/export'
import { detectionsToCsv, listDetections, walkDetections } from '../../Guardian/operator/detections'
import { positiveIntParam, queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ListDetectionsAction',
  description: 'GET /detections',
  method: 'GET',

  handle(request) {
    const filter = {
      hostId: positiveIntParam(request, 'hostId'),
      severity: queryParam(request, 'severity'),
      signature: queryParam(request, 'signature'),
      source: queryParam(request, 'source'),
      sha256: queryParam(request, 'sha256'),
      since: queryParam(request, 'since'),
      until: queryParam(request, 'until'),
      groupBy: queryParam(request, 'groupBy'),
    }
    const format = queryParam(request, 'format')

    // An export holds every match, so it walks them a page at a time rather than one list.
    if (format === 'csv') {
      const pages = walkDetections(filter)
      let started = false
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          const encoder = new TextEncoder()

          if (!started) {
            started = true
            controller.enqueue(encoder.encode(detectionsToCsv([])))
            return
          }

          const next = pages.next()

          if (next.done) {
            controller.close()
            return
          }

          controller.enqueue(encoder.encode(detectionsToCsv(next.value, { header: false })))
        },
      })
      return new Response(body, {
        status: 200,
        headers: {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="guardian-detections.csv"',
        },
      })
    }

    if (format === 'sarif') {
      const items = []
      for (const page of walkDetections(filter))
        items.push(...page)
      return response.json(detectionsToSarif(items), {
        pretty: true,
        headers: {
          'Content-Type': 'application/sarif+json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="guardian-detections.sarif.json"',
        },
      })
    }

    return response.json(listDetections(filter, {
      limit: positiveIntParam(request, 'limit'),
      before: positiveIntParam(request, 'before'),
    }))
  },
})
