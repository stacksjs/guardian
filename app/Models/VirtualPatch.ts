import { defineModel } from '@stacksjs/orm'
import { schema } from '@stacksjs/validation'

/** A proposed or active zig-waf virtual patch mitigating a web-facing CVE exposure. */
export default defineModel({
  name: 'VirtualPatch',
  table: 'virtual_patches',
  // A patch is proposed for one host's exposure, and goes with that host.
  belongsTo: [{ model: 'Host', onDelete: 'cascade' }],
  traits: {
    useUuid: true,
    useTimestamps: true,
  },
  indexes: [
    { name: 'virtual_patches_cve_site', columns: ['cve_id', 'site'] },
    { name: 'virtual_patches_host_status', columns: ['host_id', 'status'] },
  ],
  attributes: {
    hostId: { required: true, fillable: true, validation: { rule: schema.number().integer() } },
    cveId: { required: true, fillable: true, validation: { rule: schema.string().max(32) } },
    packageName: { required: true, fillable: true, validation: { rule: schema.string().max(255) } },
    site: { required: true, fillable: true, validation: { rule: schema.string().max(255) } },
    policyName: { required: true, fillable: true, validation: { rule: schema.string().max(120) } },
    policyVersion: { required: false, fillable: true, validation: { rule: schema.string().max(64) } },
    ruleKind: {
      required: true,
      fillable: true,
      default: 'custom_secrule',
      validation: { rule: schema.enum(['crs_enable', 'custom_secrule']) },
    },
    ruleId: { required: true, fillable: true, validation: { rule: schema.number().min(1) } },
    secRule: { type: 'text', required: true, fillable: true, validation: { rule: schema.string() } },
    mode: {
      required: true,
      fillable: true,
      default: 'detection',
      validation: { rule: schema.enum(['detection', 'blocking']) },
    },
    status: {
      required: true,
      fillable: true,
      default: 'proposed',
      validation: { rule: schema.enum(['proposed', 'approved', 'rolled_out', 'rolled_back', 'rejected']) },
    },
    approvedBy: { required: false, fillable: true, validation: { rule: schema.string().max(255) } },
    approvedAt: { required: false, fillable: true, validation: { rule: schema.timestamp() } },
    rolledBackBy: { required: false, fillable: true, validation: { rule: schema.string().max(255) } },
    rolledBackAt: { required: false, fillable: true, validation: { rule: schema.timestamp() } },
    reason: { required: false, fillable: true, validation: { rule: schema.string().max(2000) } },
  },
} as const)
