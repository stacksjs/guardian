/**
 * Scheduled sweeper evaluating stale hosts and cross-engine correlated incidents and
 * dispatching notifications through Guardian's alert engine (#59).
 *
 * Both are conditions that persist, so each alerts when it starts or materially changes, not
 * once per cooldown for as long as it lasts. What was alerted is kept between sweeps, and only
 * for conditions still present, so a host that recovers and goes stale again alerts again.
 */
import { type AlertDeliveryRecord, type DispatchOptions, dispatchAlertEvent, resealAlertChannels } from './alerts'
import { type CorrelatedIncident, buildCorrelatedIncidents } from './correlation'
import { listHosts } from './operator/hosts'
import { jsonObject } from './rows'
import { getSettingRaw, setSetting } from './settings'
import { type Severity, severityRank } from './severity'

export interface AlertSweepSummary {
  checkedAt: string
  staleHostsFound: number
  incidentsEvaluated: number
  deliveries: AlertDeliveryRecord[]
}

const SWEEP_STATE_KEY = 'alert_sweep_state'

interface AlertedIncident {
  /** The incident's identity across sweeps: the id it had when it was first alerted. */
  key: string
  /** Severity and engines when last alerted; a change to either alerts again. */
  signature: string
  /** Its timeline event ids, so the incident is recognised after events join or age out. */
  events: string[]
}

interface SweepState {
  /** Stale host id to the last check-in its stale episode began from. */
  staleHosts: Record<string, string>
  incidents: AlertedIncident[]
}

function readSweepState(): SweepState {
  // A damaged record reads as an empty one: that costs one repeat of each alert, never a missed one.
  const parsed = jsonObject(getSettingRaw(SWEEP_STATE_KEY)) as Partial<SweepState> | null
  return {
    staleHosts: parsed?.staleHosts && typeof parsed.staleHosts === 'object' ? parsed.staleHosts : {},
    incidents: Array.isArray(parsed?.incidents) ? parsed.incidents : [],
  }
}

function incidentSignature(inc: CorrelatedIncident): string {
  return `${inc.severity}:${[...inc.engines].sort().join('+')}`
}

/** What became of an incident since it was alerted with `before`, for the title of the new alert. */
export function incidentChange(before: string, inc: Pick<CorrelatedIncident, 'severity' | 'engines'>): string {
  const [severity, engines = ''] = before.split(':') as [Severity, string?]
  const change = severityRank(inc.severity) - severityRank(severity)
  if (change > 0)
    return 'escalated'
  if (change < 0)
    return `lowered to ${inc.severity}`
  const joined = inc.engines.filter(engine => !engines.split('+').includes(engine))
  return joined.length > 0 ? `now also seen by ${joined.join(', ')}` : 'updated'
}

/** Whether these deliveries got the alert out: every attempt failing means try again next sweep. */
function reachedSomeone(deliveries: AlertDeliveryRecord[]): boolean {
  return deliveries.length === 0 || deliveries.some(d => d.status !== 'failed')
}

export async function sweepSecurityAlerts(options: DispatchOptions = {}): Promise<AlertSweepSummary> {
  const nowMs = options.nowMs ?? Date.now()
  await resealAlertChannels()
  const deliveries: AlertDeliveryRecord[] = []
  const previous = readSweepState()
  const next: SweepState = { staleHosts: {}, incidents: [] }

  const hosts = listHosts(nowMs)
  const staleHosts = hosts.filter(h => h.enrolmentState === 'active' && h.stale)

  for (const host of staleHosts) {
    const episode = host.lastSeenAt ?? 'never'
    const hostKey = String(host.id)
    if (previous.staleHosts[hostKey] === episode) {
      next.staleHosts[hostKey] = episode
      continue
    }
    const sent = await dispatchAlertEvent({
      kind: 'stale_host',
      severity: 'high',
      title: `Host ${host.name} is stale`,
      summary: `Enrolled host ${host.name} (${host.platform}) has not reported in ${host.staleMinutes ?? 'over threshold'} minutes.`,
      dedupKey: `stale_host:${host.id}:${episode}`,
      hostName: host.name,
      occurredAt: new Date(nowMs).toISOString(),
      metadata: {
        hostId: host.id,
        platform: host.platform,
        lastSeenAt: host.lastSeenAt,
        staleMinutes: host.staleMinutes,
      },
    }, options)
    deliveries.push(...sent)
    if (reachedSomeone(sent))
      next.staleHosts[hostKey] = episode
  }

  const incidents = buildCorrelatedIncidents()
  const alertableIncidents = incidents.filter(inc => inc.engines.length >= 2 || severityRank(inc.severity) >= severityRank('high'))

  for (const inc of alertableIncidents) {
    const events = inc.timeline.map(e => e.id)
    const eventSet = new Set(events)
    const known = previous.incidents.find(p => p.events.some(e => eventSet.has(e)))
    const key = known?.key ?? inc.id
    const signature = incidentSignature(inc)
    if (known?.signature === signature) {
      next.incidents.push({ key, signature, events })
      continue
    }
    const sent = await dispatchAlertEvent({
      kind: 'incident',
      severity: inc.severity,
      title: known ? `${inc.title} (${incidentChange(known.signature, inc)})` : inc.title,
      summary: `Correlated ${inc.severity} incident across ${inc.hostNames.join(', ') || 'fleet'} (${inc.engines.join(', ')}, ${inc.eventCount} events).`,
      dedupKey: `incident:${key}:${signature}`,
      hostName: inc.hostNames[0],
      occurredAt: inc.endedAt || new Date(nowMs).toISOString(),
      metadata: {
        incidentId: inc.id,
        engines: inc.engines,
        hosts: inc.hostNames,
        sourceIps: inc.sourceIps,
        eventCount: inc.eventCount,
      },
    }, options)
    deliveries.push(...sent)
    if (reachedSomeone(sent))
      next.incidents.push({ key, signature, events })
    else if (known)
      next.incidents.push(known)
  }

  setSetting(SWEEP_STATE_KEY, JSON.stringify(next), 'system:alerts')

  return {
    checkedAt: new Date(nowMs).toISOString(),
    staleHostsFound: staleHosts.length,
    incidentsEvaluated: alertableIncidents.length,
    deliveries,
  }
}
