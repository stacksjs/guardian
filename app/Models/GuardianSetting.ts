import { defineModel } from '@stacksjs/orm'
import { schema } from '@stacksjs/validation'

/** Operator-managed Guardian server settings (WAF controller, thresholds, opt-in feeds). */
export default defineModel({
  name: 'GuardianSetting',
  table: 'guardian_settings',
  traits: {
    useTimestamps: true,
  },
  indexes: [
    { name: 'guardian_settings_key_unique', columns: ['key'], unique: true },
  ],
  attributes: {
    key: { required: true, fillable: true, validation: { rule: schema.string().max(120) } },
    value: { type: 'text', required: true, fillable: true, validation: { rule: schema.string() } },
    updatedBy: { required: false, fillable: true, validation: { rule: schema.string().max(255) } },
  },
} as const)
