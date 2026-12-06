/**
 * Scheduled sweeper evaluating stale hosts and cross-engine correlated incidents and
 * dispatching notifications through Guardian's alert engine (#59).
 */
import { type AlertDeliveryRecord, type DispatchOptions, dispatchAlertEvent } from './alerts'
import { buildCorrelatedIncidents } from './correlation'
import { listHosts } from './operator-api'
import { severityRank } from './severity'

export interface AlertSweepSummary {
  checkedAt: string
  staleHostsFound: number
  incidentsEvaluated: number
  deliveries: AlertDeliveryRecord[]
}

export async function sweepSecurityAlerts(options: DispatchOptions = {}): Promise<AlertSweepSummary> {
  const nowMs = options.nowMs ?? Date.now()
  const deliveries: AlertDeliveryRecord[] = []

  const hosts = listHosts(nowMs)
  const staleHosts = hosts.filter(h => h.enrolmentState === 'active' && h.stale)

  for (const host of staleHosts) {
    const sent = await dispatchAlertEvent({
      kind: 'stale_host',
      severity: 'high',
      title: `Host ${host.name} is stale`,
      summary: `Enrolled host ${host.name} (${host.platform}) has not reported in ${host.staleMinutes ?? 'over threshold'} minutes.`,
      dedupKey: `stale_host:${host.id}`,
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
  }

  const incidents = buildCorrelatedIncidents()
  const alertableIncidents = incidents.filter(inc => inc.engines.length >= 2 || severityRank(inc.severity) >= severityRank('high'))

  for (const inc of alertableIncidents) {
    const sent = await dispatchAlertEvent({
      kind: 'incident',
      severity: inc.severity,
      title: inc.title,
      summary: `Correlated ${inc.severity} incident across ${inc.hostNames.join(', ') || 'fleet'} (${inc.engines.join(', ')}, ${inc.eventCount} events).`,
      dedupKey: `incident:${inc.id}`,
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
  }

  return {
    checkedAt: new Date(nowMs).toISOString(),
    staleHostsFound: staleHosts.length,
    incidentsEvaluated: alertableIncidents.length,
    deliveries,
  }
}
