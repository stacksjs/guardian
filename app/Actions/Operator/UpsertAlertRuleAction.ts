import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { type AlertEventKind, upsertAlertRule } from '../../Guardian/alerts'
import { resolveActor } from '../../Guardian/audit'
import { OPERATOR_BODY_LIMIT, readJsonObject } from '../../Guardian/route-params'

export default new Action({
  name: 'UpsertAlertRuleAction',
  description: 'POST /alerts/rules',
  method: 'POST',

  async handle(request) {
    const body = await readJsonObject<{
      id?: string
      name: string
      enabled?: boolean
      eventKinds: AlertEventKind[]
      minSeverity: 'info' | 'low' | 'medium' | 'high' | 'critical'
      cooldownMinutes?: number
      channelIds?: string[]
    }>(request, OPERATOR_BODY_LIMIT)
    return response.json({ rule: upsertAlertRule(body, await resolveActor(request)) }, 201)
  },
})
