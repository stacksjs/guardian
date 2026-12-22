import { defineModel } from '@stacksjs/orm'
import { schema } from '@stacksjs/validation'

/** Immutable audit trail of operator actions across hosts, quarantine, policies and WAF. */
export default defineModel({
  name: 'AuditLog',
  table: 'audit_logs',
  traits: {
    useUuid: true,
    useTimestamps: true,
  },
  indexes: [
    { name: 'audit_logs_action_created', columns: ['action', 'created_at'] },
    { name: 'audit_logs_created', columns: ['created_at'] },
    { name: 'audit_logs_target', columns: ['target_type', 'target_id'] },
    { name: 'audit_logs_chain_seq_unique', columns: ['chain_seq'], unique: true },
  ],
  attributes: {
    actor: { required: true, fillable: true, validation: { rule: schema.string().max(255) } },
    action: { required: true, fillable: true, validation: { rule: schema.string().max(120) } },
    targetType: { required: true, fillable: true, validation: { rule: schema.string().max(80) } },
    targetId: { required: true, fillable: true, validation: { rule: schema.string().max(128) } },
    reason: { required: false, fillable: true, validation: { rule: schema.string().max(2000) } },
    metadata: { required: false, fillable: true, validation: { rule: schema.json() } },
    // The entry's place in the audit hash chain and its hash (app/Guardian/audit.ts), written
    // with the entry. Null only for an entry written before the chain started.
    chainSeq: { required: false, fillable: false, type: 'bigint', validation: { rule: schema.number().min(1) } },
    chainHash: { required: false, fillable: false, validation: { rule: schema.string().max(64) } },
  },
} as const)
