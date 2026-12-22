/**
 * The web firewall page: each site's events, graduation and exclusion samples.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. It only reads.
 */
import type { WafExclusionSample } from '../../../resources/functions/waf-exclusion'
import { jsonColumn } from '../rows'
import { evaluateGraduationChecklist, exactPathPattern, recordedFpRate, renderExclusionConfigPatch, siteGraduation } from '../waf-enforcement'
import { utcIso } from '../../../packages/core/src/time'

/** How many of the newest WAF events the overview, and the exclusion preview, look at. */
export const WAF_EVENT_WINDOW = 1000

/**
 * The events an exclusion is previewed against: the window the overview reads, with only what
 * matching one needs.
 */
export function wafExclusionSamples(filter: { site?: string } = {}): WafExclusionSample[] {
  let query = db.selectFrom('waf_events').select(['site', 'rule_id', 'path', 'action'])
  if (filter.site)
    query = query.where('site', '=', filter.site)
  const rows = query.orderBy('id', 'desc').limit(WAF_EVENT_WINDOW).get() as Array<{ site: string, rule_id: number | null, path: string | null, action: string }>
  return rows.map(e => ({
    site: String(e.site),
    ruleId: e.rule_id === null || e.rule_id === undefined ? null : Number(e.rule_id),
    path: String(e.path ?? '/'),
    action: String(e.action),
  }))
}

/** Unified WAF console adapter payload combining ingested WafEvent history and graduation state (P10.10). */
export function getWafOverview(filter: { site?: string } = {}) {
  // Filter in the query, before the cap, so a quiet site's events are not crowded out by a busy one.
  let eventQuery = db.selectFrom('waf_events').selectAll()
  if (filter.site)
    eventQuery = eventQuery.where('site', '=', filter.site)
  const events = eventQuery.orderBy('id', 'desc').limit(WAF_EVENT_WINDOW).get() as Array<Record<string, unknown>>

  const siteNames = new Set<string>(events.map(e => String(e.site)))
  const gradRows = db.selectFrom('waf_graduations').selectAll().get() as Array<Record<string, unknown>>
  for (const g of gradRows) {
    if (!filter.site || String(g.site) === filter.site)
      siteNames.add(String(g.site))
  }

  const sites = [...siteNames].sort().map((site) => {
    const siteEvents = events.filter(e => String(e.site) === site)
    const grad = siteGraduation(site)
    const checklist = evaluateGraduationChecklist(grad)

    const ruleCounts = new Map<number, { ruleId: number, count: number, avgScore: number, samplePaths: Set<string>, messages: Set<string> }>()
    const scoreBuckets = { low: 0, medium: 0, high: 0, critical: 0 }

    for (const ev of siteEvents) {
      const score = Number(ev.anomaly_score ?? 0)
      if (score >= 15)
        scoreBuckets.critical++
      else if (score >= 10)
        scoreBuckets.high++
      else if (score >= 5)
        scoreBuckets.medium++
      else
        scoreBuckets.low++

      const rid = ev.rule_id === null || ev.rule_id === undefined ? null : Number(ev.rule_id)
      if (rid !== null) {
        const cur = ruleCounts.get(rid)
        const msgs = jsonColumn<string[]>(ev.messages, [])
        if (cur) {
          cur.avgScore = ((cur.avgScore * cur.count) + score) / (cur.count + 1)
          cur.count++
          cur.samplePaths.add(String(ev.path ?? '/'))
          for (const m of msgs)
            cur.messages.add(m)
        }
        else {
          ruleCounts.set(rid, {
            ruleId: rid,
            count: 1,
            avgScore: score,
            samplePaths: new Set([String(ev.path ?? '/')]),
            messages: new Set(msgs),
          })
        }
      }
    }

    const topRules = [...ruleCounts.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 10)
      .map((r) => {
        const samplePaths = [...r.samplePaths].slice(0, 5)
        return {
          ruleId: r.ruleId,
          count: r.count,
          avgScore: Math.round(r.avgScore * 10) / 10,
          samplePaths,
          // An exclusion is a regex, so a sampled path is only a safe default
          // once it is escaped and anchored: `.`, `?` or `+` in a real path
          // would otherwise widen the exclusion beyond the path that fired.
          suggestedPathPattern: samplePaths[0] ? exactPathPattern(samplePaths[0]) : undefined,
          messages: [...r.messages].slice(0, 3),
        }
      })

    // False-positive candidates: rules firing repeatedly in detection mode on the same path with moderate score
    const fpCandidates = topRules
      .filter(r => r.count >= 2 && r.avgScore <= 10)
      .map(r => ({
        ruleId: r.ruleId,
        hits: r.count,
        suggestedPathPattern: r.suggestedPathPattern,
        sampleMessage: r.messages[0] ?? `Rule ${r.ruleId} logged ${r.count} times`,
      }))

    return {
      site,
      mode: grad.mode,
      paranoiaLevel: grad.paranoiaLevel,
      inboundThreshold: grad.inboundThreshold,
      outboundThreshold: grad.outboundThreshold,
      totalEvents: siteEvents.length,
      blocked: siteEvents.filter(e => e.action === 'blocked').length,
      logged: siteEvents.filter(e => e.action === 'logged').length,
      scoreBuckets,
      topRules,
      fpCandidates,
      exclusions: grad.exclusions,
      crsGatesPassed: grad.crsGatesPassed,
      exclusionsReviewed: grad.exclusionsReviewed,
      recordedFpRate: recordedFpRate(grad),
      checklist,
      patch: renderExclusionConfigPatch({
        site,
        mode: grad.mode,
        paranoiaLevel: grad.paranoiaLevel,
        exclusions: grad.exclusions,
      }),
    }
  })

  const recentEvents = events.slice(0, 100).map(e => ({
    id: Number(e.id),
    eventId: String(e.event_id),
    hostId: Number(e.host_id),
    occurredAt: utcIso(e.occurred_at) ?? '',
    site: String(e.site),
    ruleId: e.rule_id === null || e.rule_id === undefined ? null : Number(e.rule_id),
    anomalyScore: Number(e.anomaly_score ?? 0),
    action: String(e.action),
    clientIp: e.client_ip ? String(e.client_ip) : null,
    method: String(e.method),
    path: String(e.path),
    messages: jsonColumn<string[]>(e.messages, []),
  }))

  return { sites, recentEvents }
}
