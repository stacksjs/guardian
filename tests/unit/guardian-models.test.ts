import { describe, expect, it } from 'bun:test'
import { SEVERITIES, severityRank } from '../../app/Guardian/severity'
import AuditLogModel from '../../app/Models/AuditLog'
import CveExposureModel from '../../app/Models/CveExposure'
import DetectionModel from '../../app/Models/Detection'
import FindingModel from '../../app/Models/Finding'
import GuardianSettingModel from '../../app/Models/GuardianSetting'
import HostModel from '../../app/Models/Host'
import HostCommandModel from '../../app/Models/HostCommand'
import PolicyAssignmentModel from '../../app/Models/PolicyAssignment'
import ScanModel from '../../app/Models/Scan'
import VirtualPatchModel from '../../app/Models/VirtualPatch'
import WafEventModel from '../../app/Models/WafEvent'
import WafGraduationModel from '../../app/Models/WafGraduation'

describe('Guardian domain models', () => {
  it('relate hosts to their scans, findings, CVE exposure, WAF events, commands, patches and quarantine items', () => {
    expect(HostModel.getDefinition().hasMany).toEqual([
      'Scan',
      'Finding',
      'CveExposure',
      'WafEvent',
      'EnrolmentToken',
      'HostCommand',
      'VirtualPatch',
      'QuarantineItem',
    ])
    expect(ScanModel.getDefinition().hasMany).toEqual(['Detection'])
    expect(DetectionModel.getDefinition().hasOne).toEqual(['QuarantineItem'])
  })

  it('say what happens to a row when the row it belongs to is deleted', () => {
    expect(HostCommandModel.getDefinition().belongsTo).toEqual([{ model: 'Host', onDelete: 'cascade' }])
    expect(VirtualPatchModel.getDefinition().belongsTo).toEqual([{ model: 'Host', onDelete: 'cascade' }])
    expect(PolicyAssignmentModel.getDefinition().belongsTo).toEqual([{ model: 'Policy', onDelete: 'cascade' }])
    expect(WafGraduationModel.getDefinition().belongsTo).toEqual([{ model: 'Host', onDelete: 'set null' }])
  })

  it('share one severity scale across detections, findings and CVE exposure', () => {
    for (const model of [DetectionModel, FindingModel, CveExposureModel]) {
      const attrs = model.getDefinition().attributes as Record<string, { default?: unknown }>
      expect(SEVERITIES).toContain(attrs.severity!.default as never)
    }
    expect(severityRank('critical')).toBeGreaterThan(severityRank('high'))
  })

  it('index the host and time columns dashboards query', () => {
    const names = (m: { getDefinition: () => { indexes?: readonly { name: string }[] } }) =>
      (m.getDefinition().indexes ?? []).map(i => i.name)
    expect(names(ScanModel)).toContain('scans_host_started')
    expect(names(WafEventModel)).toContain('waf_events_host_occurred')
    expect(names(HostCommandModel)).toContain('host_commands_host_status')
    expect(names(AuditLogModel)).toContain('audit_logs_action_created')
    expect(names(VirtualPatchModel)).toContain('virtual_patches_cve_site')
    expect(names(WafGraduationModel)).toContain('waf_graduations_site_unique')
    expect(names(GuardianSettingModel)).toContain('guardian_settings_key_unique')
  })
})
