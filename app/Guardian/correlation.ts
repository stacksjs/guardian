/**
 * Cross-engine incident correlation (P10.12).
 *
 * Groups signals from Guardian's three engines (file detections, zig-waf HTTP events, and host
 * findings) into unified incidents when they share a host within a configurable time window, a
 * source IP address, or a SHA-256 file hash. Produces a chronological timeline and suggests
 * reviewed ts-cloud blocklist config patches for repeat-offender IPs (never auto-blocking).
 */
import { isFindingOpen, parseUtcMs } from './risk-score'
import { getSetting } from './settings'
import { SEVERITIES, type Severity, severityRank } from './severity'

export type EngineKind = 'files' | 'waf' | 'host'

export interface TimelineEvent {
  id: string
  engine: EngineKind
  occurredAt: string
  hostId: number
  hostName: string
  severity: Severity
  title: string
  detail: string
  sourceIp?: string | null
  sha256?: string | null
  href: string
}

export interface BlocklistProposal {
  clientIp: string
  reason: string
  hitCount: number
  tsCloudDdosSnippet: string
  tsCloudRateLimitSnippet: string
}

export interface CorrelatedIncident {
  /**
   * Named after the incident's earliest event, so it stays the same from one correlation run to
   * the next while that event is in view. New events joining the incident do not change it.
   */
  id: string
  title: string
  severity: Severity
  engines: EngineKind[]
  hostIds: number[]
  hostNames: string[]
  sourceIps: string[]
  fileHashes: string[]
  startedAt: string
  endedAt: string
  eventCount: number
  timeline: TimelineEvent[]
  suggestedBlocklist: BlocklistProposal[]
}

export interface CorrelationInputs {
  hosts: Array<{ id: number, name: string }>
  detections: Array<{
    id: number
    hostId: number
    path: string
    signature: string
    source: string
    severity: Severity
    sha256: string | null
    action: string
    createdAt: string
  }>
  wafEvents: Array<{
    id: number
    hostId: number
    site: string
    ruleId: number | null
    anomalyScore: number
    action: string
    clientIp: string | null
    method: string
    path: string
    occurredAt: string
  }>
  findings: Array<{
    id: number
    hostId: number
    check: string
    category: string
    severity: Severity
    title: string
    /** Still reported and not suppressed; only open findings take part. */
    open: boolean
    lastSeenAt: string
  }>
  windowMinutes?: number
}

/**
 * The client address, or null when none is known. Events stored before unknown addresses were
 * kept as null carry the unspecified address instead, which names no client.
 */
function knownAddress(ip: string | null): string | null {
  return ip && ip !== '0.0.0.0' && ip !== '::' ? ip : null
}

function renderBlocklistProposal(ip: string, hitCount: number, reason: string): BlocklistProposal {
  const safeIp = ip.replace(/[^0-9a-fA-F:./]/g, '')
  const safeReason = reason.replace(/[\r\n'"]/g, ' ').slice(0, 160)
  return {
    clientIp: safeIp,
    reason: safeReason,
    hitCount,
    tsCloudDdosSnippet: `// ts-cloud protection/ddos.ts (reviewed blocklist entry)
ddos: {
  blocklist: [
    { cidr: '${safeIp.includes(':') ? `${safeIp}/128` : `${safeIp}/32`}', reason: '${safeReason}' },
  ],
}`,
    tsCloudRateLimitSnippet: `// ts-cloud protection/ratelimit.ts (reviewed deny rule)
ratelimit: {
  deniedIps: ['${safeIp}'], // ${safeReason}
}`,
  }
}

/**
 * Pure correlation function over records from all three engines.
 * Uses union-find over:
 *   - Same host within `windowMinutes`
 *   - Same `sourceIp` across events
 *   - Same `sha256` across detections
 */
export function correlateEvents(inputs: CorrelationInputs): CorrelatedIncident[] {
  const windowMs = (inputs.windowMinutes ?? 60) * 60_000
  const hostNames = new Map<number, string>()
  for (const h of inputs.hosts)
    hostNames.set(h.id, h.name)

  const events: Array<TimelineEvent & { ts: number }> = []

  for (const d of inputs.detections) {
    const ts = parseUtcMs(d.createdAt)
    events.push({
      id: `det-${d.id}`,
      engine: 'files',
      occurredAt: d.createdAt,
      ts: Number.isFinite(ts) ? ts : 0,
      hostId: d.hostId,
      hostName: hostNames.get(d.hostId) ?? `host-${d.hostId}`,
      severity: d.severity,
      title: `Malware detected: ${d.signature}`,
      detail: `${d.path} (${d.source}, ${d.action})`,
      sha256: d.sha256,
      href: `/dashboard/detections?id=${d.id}`,
    })
  }

  for (const w of inputs.wafEvents) {
    if (w.anomalyScore < 5 && w.action === 'passed')
      continue
    const ts = parseUtcMs(w.occurredAt)
    const sev: Severity = w.anomalyScore >= 15 ? 'critical' : w.anomalyScore >= 5 ? 'high' : 'medium'
    events.push({
      id: `waf-${w.id}`,
      engine: 'waf',
      occurredAt: w.occurredAt,
      ts: Number.isFinite(ts) ? ts : 0,
      hostId: w.hostId,
      hostName: hostNames.get(w.hostId) ?? `host-${w.hostId}`,
      severity: sev,
      title: `WAF ${w.action}: ${w.method} ${w.path} on ${w.site}`,
      detail: `Rule ${w.ruleId ?? 'anomaly'}, score ${w.anomalyScore}, IP ${w.clientIp ?? 'not reported'}`,
      sourceIp: knownAddress(w.clientIp),
      href: `/dashboard/waf?site=${encodeURIComponent(w.site)}`,
    })
  }

  for (const f of inputs.findings) {
    if (!f.open)
      continue
    if (severityRank(f.severity) < severityRank('medium'))
      continue
    const ts = parseUtcMs(f.lastSeenAt)
    events.push({
      id: `find-${f.id}`,
      engine: 'host',
      occurredAt: f.lastSeenAt,
      ts: Number.isFinite(ts) ? ts : 0,
      hostId: f.hostId,
      hostName: hostNames.get(f.hostId) ?? `host-${f.hostId}`,
      severity: f.severity,
      title: `Host finding (${f.category}): ${f.title}`,
      detail: `Check ${f.check}`,
      href: `/dashboard/hosts?host=${f.hostId}#finding-${f.id}`,
    })
  }

  if (events.length === 0)
    return []

  events.sort((a, b) => a.ts - b.ts)

  // Union-find across events
  const parent = events.map((_, i) => i)
  const find = (i: number): number => {
    while (parent[i] !== i) {
      parent[i] = parent[parent[i]!]!
      i = parent[i]!
    }
    return i
  }
  const union = (a: number, b: number) => {
    const ra = find(a)
    const rb = find(b)
    if (ra !== rb)
      parent[rb] = ra
  }

  const lastByHost = new Map<number, number>()
  const firstByIp = new Map<string, number>()
  const firstByHash = new Map<string, number>()

  for (let i = 0; i < events.length; i++) {
    const ev = events[i]!
    // 1. Same host within correlation window
    const prevHostIdx = lastByHost.get(ev.hostId)
    if (prevHostIdx !== undefined && Math.abs(ev.ts - events[prevHostIdx]!.ts) <= windowMs)
      union(prevHostIdx, i)
    lastByHost.set(ev.hostId, i)

    // 2. Same source IP
    if (ev.sourceIp) {
      const prevIpIdx = firstByIp.get(ev.sourceIp)
      if (prevIpIdx !== undefined)
        union(prevIpIdx, i)
      else
        firstByIp.set(ev.sourceIp, i)
    }

    // 3. Same file SHA-256 hash
    if (ev.sha256) {
      const prevHashIdx = firstByHash.get(ev.sha256)
      if (prevHashIdx !== undefined)
        union(prevHashIdx, i)
      else
        firstByHash.set(ev.sha256, i)
    }
  }

  const groups = new Map<number, Array<TimelineEvent & { ts: number }>>()
  for (let i = 0; i < events.length; i++) {
    const root = find(i)
    const list = groups.get(root) ?? []
    list.push(events[i]!)
    groups.set(root, list)
  }

  const incidents: CorrelatedIncident[] = []
  for (const members of groups.values()) {
    const engineSet = new Set<EngineKind>(members.map(m => m.engine))
    const hostIdSet = new Set<number>(members.map(m => m.hostId))
    const hostNameSet = new Set<string>(members.map(m => m.hostName))
    const ipCounts = new Map<string, number>()
    const hashSet = new Set<string>()
    let worst: Severity = 'info'

    for (const m of members) {
      if (severityRank(m.severity) > severityRank(worst))
        worst = m.severity
      if (m.sourceIp)
        ipCounts.set(m.sourceIp, (ipCounts.get(m.sourceIp) ?? 0) + 1)
      if (m.sha256)
        hashSet.add(m.sha256)
    }

    // Corroboration from a second engine raises the worst severity by one step, up to critical.
    if (engineSet.size >= 2)
      worst = SEVERITIES[Math.min(severityRank(worst) + 1, SEVERITIES.length - 1)]!

    const suggestedBlocklist: BlocklistProposal[] = []
    for (const [ip, hits] of ipCounts.entries()) {
      if (hits >= 3 || (hits >= 1 && (engineSet.has('files') || engineSet.has('host')))) {
        suggestedBlocklist.push(
          renderBlocklistProposal(
            ip,
            hits,
            engineSet.size >= 2
              ? `Correlated multi-engine incident (${[...engineSet].join(' + ')})`
              : `Repeat WAF offender (${hits} high-anomaly events)`,
          ),
        )
      }
    }

    const sortedTimeline: TimelineEvent[] = members.map(({ ts: _ts, ...rest }) => rest)
    const engines = [...engineSet]
    const hostList = [...hostNameSet]
    const title = engines.length >= 2
      ? `Correlated ${engines.join(' + ')} incident on ${hostList.join(', ')}`
      : sortedTimeline[0]!.title

    incidents.push({
      // Members keep the time order of `events`, so the first is the earliest.
      id: `inc-${members[0]!.id}`,
      title,
      severity: worst,
      engines,
      hostIds: [...hostIdSet],
      hostNames: hostList,
      sourceIps: [...ipCounts.keys()],
      fileHashes: [...hashSet],
      startedAt: sortedTimeline[0]!.occurredAt,
      endedAt: sortedTimeline[sortedTimeline.length - 1]!.occurredAt,
      eventCount: sortedTimeline.length,
      timeline: sortedTimeline,
      suggestedBlocklist,
    })
  }

  incidents.sort((a, b) =>
    (b.engines.length - a.engines.length)
    || (severityRank(b.severity) - severityRank(a.severity))
    || b.endedAt.localeCompare(a.endedAt),
  )
  return incidents
}

/** Load recent records from the database and run cross-engine correlation. */
export function buildCorrelatedIncidents(windowMinutes?: number): CorrelatedIncident[] {
  const windowMin = windowMinutes ?? getSetting('correlation_window_minutes')
  const hostRows = db.selectFrom('hosts').select(['id', 'name']).get() as Array<{ id: number, name: string }>
  const detectionRows = db.selectFrom('detections').selectAll().orderBy('id', 'desc').limit(500).get() as Array<Record<string, unknown>>
  // Only the scans these detections came from, not every scan ever run.
  const scanHost = new Map<number, number>()
  const scanIds = [...new Set(detectionRows.map(d => Number(d.scan_id)))]
  if (scanIds.length > 0) {
    for (const scan of db.selectFrom('scans').select(['id', 'host_id']).where('id', 'in', scanIds).get() as Array<{ id: number, host_id: number }>)
      scanHost.set(Number(scan.id), Number(scan.host_id))
  }
  const detections = detectionRows
    .filter(d => scanHost.has(Number(d.scan_id)))
    .map(d => ({
      id: Number(d.id),
      hostId: scanHost.get(Number(d.scan_id))!,
      path: String(d.path),
      signature: String(d.signature),
      source: String(d.source ?? 'clamav'),
      severity: String(d.severity ?? 'high') as Severity,
      sha256: d.sha256 ? String(d.sha256) : null,
      action: String(d.action ?? 'reported'),
      createdAt: String(d.created_at ?? new Date().toISOString()),
    }))

  const wafRows = db.selectFrom('waf_events').selectAll().orderBy('id', 'desc').limit(1000).get() as Array<Record<string, unknown>>
  const wafEvents = wafRows.map(w => ({
    id: Number(w.id),
    hostId: Number(w.host_id),
    site: String(w.site),
    ruleId: w.rule_id === null || w.rule_id === undefined ? null : Number(w.rule_id),
    anomalyScore: Number(w.anomaly_score ?? 0),
    action: String(w.action ?? 'logged'),
    clientIp: w.client_ip ? String(w.client_ip) : null,
    method: String(w.method ?? 'GET'),
    path: String(w.path ?? '/'),
    occurredAt: String(w.occurred_at ?? w.created_at ?? new Date().toISOString()),
  }))

  const nowMs = Date.now()
  const findingRows = db.selectFrom('findings').selectAll().orderBy('id', 'desc').limit(500).get() as Array<Record<string, unknown>>
  const findings = findingRows.map(f => ({
    id: Number(f.id),
    hostId: Number(f.host_id),
    check: String(f.check),
    category: String(f.category),
    severity: String(f.severity ?? 'medium') as Severity,
    title: String(f.title),
    open: isFindingOpen(f, nowMs),
    lastSeenAt: String(f.last_seen_at ?? f.created_at ?? new Date().toISOString()),
  }))

  return correlateEvents({
    hosts: hostRows.map(h => ({ id: Number(h.id), name: String(h.name) })),
    detections,
    wafEvents,
    findings,
    windowMinutes: windowMin,
  })
}
