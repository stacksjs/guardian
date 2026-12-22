import { defineModel } from '@stacksjs/orm'
import { schema } from '@stacksjs/validation'

/** Per-site WAF enforcement mode, exclusions, and mode-graduation checklist state. */
export default defineModel({
  name: 'WafGraduation',
  table: 'waf_graduations',
  // A site's graduation outlives the host that first reported it.
  belongsTo: [{ model: 'Host', onDelete: 'set null' }],
  traits: {
    useUuid: true,
    useTimestamps: true,
  },
  indexes: [
    { name: 'waf_graduations_site_unique', columns: ['site'], unique: true },
  ],
  attributes: {
    site: { required: true, fillable: true, validation: { rule: schema.string().max(255) } },
    mode: {
      required: true,
      fillable: true,
      default: 'detection',
      validation: { rule: schema.enum(['off', 'detection', 'blocking']) },
    },
    paranoiaLevel: { required: true, fillable: true, default: 1, validation: { rule: schema.number().integer().min(1).max(4) } },
    inboundThreshold: { required: true, fillable: true, default: 5, validation: { rule: schema.number().integer().min(1) } },
    outboundThreshold: { required: true, fillable: true, default: 4, validation: { rule: schema.number().integer().min(1) } },
    detectionStartedAt: { type: 'timestamp', required: false, fillable: true, validation: { rule: schema.timestamp() } },
    crsGatesPassed: { required: true, fillable: true, default: false, validation: { rule: schema.boolean() } },
    fpRate: { required: true, fillable: true, default: 0, type: 'double', validation: { rule: schema.number().min(0).max(1) } },
    /** When an operator recorded `fpRate`; null while no rate has been measured. */
    fpRateMeasuredAt: { type: 'timestamp', required: false, fillable: true, validation: { rule: schema.timestamp() } },
    maxFpRate: { required: true, fillable: true, default: 0.01, type: 'double', validation: { rule: schema.number().min(0).max(0.01) } },
    minDetectionDays: { required: true, fillable: true, default: 7, validation: { rule: schema.number().integer().min(7).max(365) } },
    exclusions: { required: false, fillable: true, validation: { rule: schema.json() } },
    exclusionsReviewed: { required: true, fillable: true, default: false, validation: { rule: schema.boolean() } },
    graduatedBy: { required: false, fillable: true, validation: { rule: schema.string().max(255) } },
    graduatedAt: { type: 'timestamp', required: false, fillable: true, validation: { rule: schema.timestamp() } },
    rollbackReason: { required: false, fillable: true, validation: { rule: schema.string().max(2000) } },
  },
} as const)
