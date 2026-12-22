import { defineModel } from '@stacksjs/orm'
import { schema } from '@stacksjs/validation'

/** A queued operator command delivered to an enrolled host on its next poll or heartbeat. */
export default defineModel({
  name: 'HostCommand',
  table: 'host_commands',
  // A command is queued for one host, and goes with that host.
  belongsTo: [{ model: 'Host', onDelete: 'cascade' }],
  traits: {
    useUuid: true,
    useTimestamps: true,
  },
  indexes: [
    { name: 'host_commands_host_status', columns: ['host_id', 'status'] },
    // The expiry sweep reads open commands across every host, and quarantine and policy views
    // read them by kind.
    { name: 'host_commands_status_kind', columns: ['status', 'kind'] },
    // Retention removes finished commands by when they finished.
    { name: 'host_commands_status_completed', columns: ['status', 'completed_at'] },
  ],
  attributes: {
    hostId: { required: true, fillable: true, validation: { rule: schema.number().integer() } },
    kind: {
      required: true,
      fillable: true,
      validation: { rule: schema.enum(['quarantine_restore', 'quarantine_delete', 'policy_sync', 'scan_now', 'feed_update']) },
    },
    payload: { required: false, fillable: true, validation: { rule: schema.json() } },
    status: {
      required: true,
      fillable: true,
      default: 'pending',
      validation: { rule: schema.enum(['pending', 'delivered', 'completed', 'failed', 'expired', 'cancelled']) },
    },
    result: { required: false, fillable: true, validation: { rule: schema.json() } },
    issuedBy: { required: false, fillable: true, validation: { rule: schema.string().max(255) } },
    reason: { required: false, fillable: true, validation: { rule: schema.string().max(1000) } },
    overrideSignature: { required: true, fillable: true, default: false, validation: { rule: schema.boolean() } },
    deliveredAt: { required: false, fillable: true, validation: { rule: schema.timestamp() } },
    completedAt: { required: false, fillable: true, validation: { rule: schema.timestamp() } },
  },
} as const)
