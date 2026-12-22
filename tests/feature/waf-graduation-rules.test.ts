import { beforeAll, describe, expect, it } from 'bun:test'
import { authenticateHost, createEnrolmentToken, enrolHost, ingestWafEvents } from '../../app/Guardian/ingest'
import { evaluateGraduationChecklist, getOrCreateSiteGraduation, graduateSiteToBlocking, rollbackSiteToDetection, updateSiteGraduationChecks } from '../../app/Guardian/waf-enforcement'
import { freshDatabase } from '../support/database'

const site = 'rules.example'

/** What `run` threw, which the operator API answers with: a refusal must be a 422, not a 500. */
function refusal(run: () => unknown): { status?: number, message: string } {
  try {
    run()
  }
  catch (error) {
    return error as { status?: number, message: string }
  }
  throw new Error('expected a refusal')
}

describe('a site\'s graduation holds to the WafGraduation model\'s rules', () => {
  beforeAll(async () => {
    await freshDatabase()
    const { credential } = enrolHost({ token: createEnrolmentToken('waf-rules'), name: 'waf-rules', platform: 'linux', role: 'server' })
    const host = authenticateHost(credential)!
    ingestWafEvents(host, [{ eventId: 'rules-1', occurredAt: new Date().toISOString(), site, ruleId: 941100, anomalyScore: 5, action: 'logged', clientIp: '198.51.100.30', method: 'GET', path: '/', messages: [] }])
  }, 60_000)

  it('refuses a paranoia level outside 1 to 4, or not a whole number, and keeps the one it had', () => {
    // Each is outside what the type allows, as a request body can be.
    for (const paranoiaLevel of [0, 5, 99, 2.5, '3'] as never[])
      expect(() => updateSiteGraduationChecks(site, { paranoiaLevel }, 'ops@example.com')).toThrow(/paranoia/i)
    expect(refusal(() => updateSiteGraduationChecks(site, { paranoiaLevel: 99 as never }, 'ops@example.com')).status).toBe(422)
    expect(getOrCreateSiteGraduation(site).paranoiaLevel).toBe(1)
    expect(updateSiteGraduationChecks(site, { paranoiaLevel: 2 }, 'ops@example.com').paranoiaLevel).toBe(2)
  })

  it('refuses an anomaly threshold below 1, or not a whole number', () => {
    for (const inboundThreshold of [0, -5, 1.5])
      expect(() => updateSiteGraduationChecks(site, { inboundThreshold }, 'ops@example.com')).toThrow(/inbound/i)
    for (const outboundThreshold of [0, 2.5])
      expect(() => updateSiteGraduationChecks(site, { outboundThreshold }, 'ops@example.com')).toThrow(/outbound/i)
    expect(updateSiteGraduationChecks(site, { inboundThreshold: 7, outboundThreshold: 3 }, 'ops@example.com')).toMatchObject({ inboundThreshold: 7, outboundThreshold: 3 })
  })

  it('refuses a checklist answer that is not true or false, rather than storing it as unchecked', () => {
    expect(() => updateSiteGraduationChecks(site, { crsGatesPassed: 'yes' as never }, 'ops@example.com')).toThrow(/crs/i)
    expect(() => updateSiteGraduationChecks(site, { exclusionsReviewed: 1 as never }, 'ops@example.com')).toThrow(/exclusions/i)
    expect(updateSiteGraduationChecks(site, { crsGatesPassed: true }, 'ops@example.com').crsGatesPassed).toBe(true)
  })

  it('refuses a rollback reason longer than the 2000 characters the model keeps, and stays in blocking mode', () => {
    updateSiteGraduationChecks(site, { crsGatesPassed: true, fpRate: 0.002, exclusionsReviewed: true }, 'ops@example.com')
    const tenDaysOn = Date.now() + 10 * 86_400_000
    expect(graduateSiteToBlocking(site, 'ops@example.com', '10 clean days in detection', tenDaysOn).mode).toBe('blocking')
    expect(() => rollbackSiteToDetection(site, 'ops@example.com', 'x'.repeat(2001), tenDaysOn)).toThrow(/rollbackReason/i)
    expect(getOrCreateSiteGraduation(site).mode).toBe('blocking')
    expect(rollbackSiteToDetection(site, 'ops@example.com', 'x'.repeat(2000), tenDaysOn).rollbackReason).toHaveLength(2000)
  })

  it('counts a false-positive rate only once it is recorded, and again after a rollback', () => {
    const measured = 'measured.example'
    const { credential } = enrolHost({ token: createEnrolmentToken('waf-measured'), name: 'waf-measured', platform: 'linux', role: 'server' })
    ingestWafEvents(authenticateHost(credential)!, [{ eventId: 'measured-1', occurredAt: new Date().toISOString(), site: measured, ruleId: 941100, anomalyScore: 5, action: 'logged', clientIp: '198.51.100.31', method: 'GET', path: '/', messages: [] }])
    const day = 86_400_000
    const gate = (nowMs: number) => evaluateGraduationChecklist(getOrCreateSiteGraduation(measured), nowMs).items.find(i => i.id === 'fp_rate')!

    // Everything else is ready, and nobody has measured the rate.
    updateSiteGraduationChecks(measured, { crsGatesPassed: true, exclusionsReviewed: true }, 'ops@example.com')
    expect(gate(Date.now())).toMatchObject({ passed: false, detail: 'No rate recorded for this detection period' })
    expect(() => graduateSiteToBlocking(measured, 'ops@example.com', 'Looks quiet', Date.now() + 10 * day)).toThrow(/False-positive rate/)

    // A rate of zero counts when it is the one recorded.
    updateSiteGraduationChecks(measured, { fpRate: 0 }, 'ops@example.com')
    expect(gate(Date.now())).toMatchObject({ passed: true, detail: 'Measured at 0.00%' })
    expect(graduateSiteToBlocking(measured, 'ops@example.com', 'Measured clean', Date.now() + 10 * day).mode).toBe('blocking')

    // Rolled back, the earlier measurement is of the period that went wrong.
    rollbackSiteToDetection(measured, 'ops@example.com', 'Blocking real visitors', Date.now() + 11 * day)
    expect(gate(Date.now() + 30 * day).passed).toBe(false)
  })
})
