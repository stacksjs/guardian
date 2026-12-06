import { defineCommand } from '@stacksjs/cli'
import { db } from '@stacksjs/database'
import AuditLog from '../Models/AuditLog'
import CveExposure from '../Models/CveExposure'
import Detection from '../Models/Detection'
import EnrolmentToken from '../Models/EnrolmentToken'
import Finding from '../Models/Finding'
import GuardianSetting from '../Models/GuardianSetting'
import Host from '../Models/Host'
import HostCommand from '../Models/HostCommand'
import Policy from '../Models/Policy'
import PolicyAssignment from '../Models/PolicyAssignment'
import QuarantineItem from '../Models/QuarantineItem'
import Scan from '../Models/Scan'
import SignatureFeed from '../Models/SignatureFeed'
import VirtualPatch from '../Models/VirtualPatch'
import WafEvent from '../Models/WafEvent'
import WafGraduation from '../Models/WafGraduation'
import { seedGuardianDemoFleet } from '../Guardian/seed'

export default defineCommand((cli) => {
  cli
    .command('guardian:seed', 'Seed realistic Guardian hosts, detections, findings, CVEs, WAF events, feeds, and policies')
    .action(() => {
      Object.assign(globalThis, {
        db,
        AuditLog,
        CveExposure,
        Detection,
        EnrolmentToken,
        Finding,
        GuardianSetting,
        Host,
        HostCommand,
        Policy,
        PolicyAssignment,
        QuarantineItem,
        Scan,
        SignatureFeed,
        VirtualPatch,
        WafEvent,
        WafGraduation,
      })
      const result = seedGuardianDemoFleet()
      if (result.skipped)
        console.log('Guardian demo fleet is already seeded.')
      else
        console.log(`Seeded Guardian demo fleet (${result.hostsSeeded} hosts).`)
    })
})
