import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { getDetectionDetail } from '../../Guardian/operator/detections'
import { idParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ShowDetectionAction',
  description: 'GET /detections/{id}',
  method: 'GET',

  handle(request) {
    return response.json(getDetectionDetail(idParam(request, 'Detection')))
  },
})
