import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { buildPostgresMonthlyPartitionSql, getRetentionPolicy } from '../../Guardian/retention'

export default new Action({
  name: 'RetentionPolicyAction',
  description: 'GET /retention',
  method: 'GET',

  handle() {
    const now = new Date()
    const startMonth = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`
    return response.json({
      policy: getRetentionPolicy(),
      postgresPartitions: buildPostgresMonthlyPartitionSql({ table: 'waf_events', startMonth, months: 3 }),
    })
  },
})
