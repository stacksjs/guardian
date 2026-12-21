import { defineModel } from '@stacksjs/orm'
import { schema } from '@stacksjs/validation'

/** Assignment of a Guardian policy to a specific host, host role, platform, or the entire fleet. */
export default defineModel({
  name: 'PolicyAssignment',
  table: 'policy_assignments',
  // An assignment means nothing once its policy is gone.
  belongsTo: [{ model: 'Policy', onDelete: 'cascade' }],
  traits: {
    useUuid: true,
    useTimestamps: true,
  },
  indexes: [
    { name: 'policy_assignments_target_unique', columns: ['target_type', 'target_value'], unique: true },
  ],
  attributes: {
    policyId: { required: true, fillable: true, validation: { rule: schema.number().integer() } },
    targetType: {
      required: true,
      fillable: true,
      validation: { rule: schema.enum(['host', 'role', 'platform', 'all']) },
    },
    targetValue: { required: true, fillable: true, validation: { rule: schema.string().max(128) } },
    assignedBy: { required: false, fillable: true, validation: { rule: schema.string().max(255) } },
  },
} as const)
