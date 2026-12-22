import { Action } from '@stacksjs/actions/runtime'
import { HttpError } from '@stacksjs/error-handling'
import { response } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { recordAudit, resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT } from '../../Guardian/route-params'
import { updateSettings } from '../../Guardian/settings'

export default new Action({
  name: 'UpdateSettingsAction',
  description: 'PATCH /settings',
  method: 'PATCH',

  async handle(request) {
    const body = await readJsonBody(request, OPERATOR_BODY_LIMIT)
    if (typeof body !== 'object' || body === null || Array.isArray(body))
      throw new HttpError(422, 'Settings must be a JSON object.')

    const actor = await resolveActor(request)
    const { snapshot, changed } = await updateSettings(body as Record<string, unknown>, actor)
    // The audit names what changed, never a secret's value.
    recordAudit({
      actor,
      action: 'settings.updated',
      targetType: 'settings',
      targetId: 'guardian',
      metadata: { keys: changed },
    })
    return response.json(snapshot)
  },
})
