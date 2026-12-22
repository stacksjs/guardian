/**
 * Standard security exchange format serializers shared by `@guardian/cli` and Guardian's
 * `/api/operator/*` HTTP endpoints (#54):
 * - SARIF 2.1.0 for file malware detections and host posture findings
 * - CycloneDX 1.5 VEX JSON for CVE exposure inventories
 * - STIX 2.1 Bundles for cross-engine correlated incidents
 */
import * as crypto from 'node:crypto'
import { isIP } from 'node:net'
import type { CveExposureReport, DetectionReport, FindingReport, Severity } from './report'
import { GUARDIAN_VERSION } from './version'

export interface ExportToolInfo {
  name?: string
  version?: string
  informationUri?: string
  timestamp?: string
}

export interface SarifRule {
  id: string
  name: string
  shortDescription: { text: string }
  defaultConfiguration: { level: 'error' | 'warning' | 'note' }
  properties?: Record<string, unknown>
}

export type SarifLocation =
  | { physicalLocation: { artifactLocation: { uri: string } } }
  | { logicalLocations: Array<{ fullyQualifiedName: string, kind: 'resource' }> }

export interface SarifResult {
  ruleId: string
  level: 'error' | 'warning' | 'note'
  message: { text: string }
  locations: SarifLocation[]
  partialFingerprints?: Record<string, string>
  properties?: Record<string, unknown>
}

export interface SarifLog {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json'
  version: '2.1.0'
  runs: Array<{
    tool: {
      driver: {
        name: string
        version: string
        informationUri: string
        rules: SarifRule[]
      }
    }
    invocations: Array<{
      executionSuccessful: boolean
      endTimeUtc: string
    }>
    results: SarifResult[]
  }>
}

export interface CycloneDxVexBom {
  $schema: 'http://cyclonedx.org/schema/bom-1.5.schema.json'
  bomFormat: 'CycloneDX'
  specVersion: '1.5'
  serialNumber: string
  version: number
  metadata: {
    timestamp: string
    tools: {
      components: Array<{
        type: 'application'
        name: string
        version: string
      }>
    }
  }
  components: Array<{
    'type': 'library' | 'application'
    'bom-ref': string
    'name': string
    'version': string
    'purl': string
    'properties'?: Array<{ name: string, value: string }>
  }>
  vulnerabilities: Array<{
    id: string
    source: { name: string, url: string }
    ratings: Array<{
      severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
      score?: number
      method?: 'CVSSv31'
    }>
    affects: Array<{ ref: string }>
    analysis: {
      state: 'exploitable' | 'in_triage' | 'not_affected' | 'resolved'
      detail: string
    }
    recommendation?: string
    properties?: Array<{ name: string, value: string }>
  }>
}

export interface StixObject {
  type: string
  spec_version: '2.1'
  id: string
  created: string
  modified: string
  [key: string]: unknown
}

export interface StixBundle {
  type: 'bundle'
  id: string
  objects: StixObject[]
}

export interface ExportableDetection {
  path: string
  containerPath?: string | null
  signature: string
  source: string
  severity: Severity
  sha256?: string | null
  action?: string
  hostName?: string
  createdAt?: string
}

export interface ExportableCveExposure {
  cveId: string
  ecosystem: string
  package: string
  installedVersion: string
  fixedVersion?: string | null
  severity: Severity
  cvss?: number | null
  kev: boolean
  hostName?: string
}

export interface ExportableIncident {
  id: string
  title: string
  severity: Severity
  hostNames?: string[]
  hosts?: string[]
  sourceIps?: string[]
  sharedIps?: string[]
  fileHashes?: string[]
  sharedHashes?: string[]
  startedAt?: string
  firstSeen?: string
  endedAt?: string
  lastSeen?: string
  summary?: string
  eventCount?: number
}

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high')
    return 'error'
  if (severity === 'medium')
    return 'warning'
  return 'note'
}

function deterministicUuid(seed: string): string {
  const hex = crypto.createHash('sha256').update(seed).digest('hex').slice(0, 32)
  // Format as UUIDv5-style variant/version bits
  const p1 = hex.slice(0, 8)
  const p2 = hex.slice(8, 12)
  const p3 = `5${hex.slice(13, 16)}`
  const p4 = `${((Number.parseInt(hex.slice(16, 18), 16) & 0x3F) | 0x80).toString(16).padStart(2, '0')}${hex.slice(18, 20)}`
  const p5 = hex.slice(20, 32)
  return `${p1}-${p2}-${p3}-${p4}-${p5}`
}

/**
 * A file path as the URI SARIF requires: an absolute path, POSIX or Windows, as a `file:` URI,
 * and a relative one as a relative reference, with every segment percent-encoded so a space,
 * `#`, `%` or `:` in a file name is part of the name and not URI syntax.
 */
export function sarifArtifactUri(rawPath: string): string {
  // A backslash separates folders in a Windows path only; elsewhere it is part of a name.
  const slashed = /^(?:[A-Z]:[\\/]|\\\\)/i.test(rawPath) ? rawPath.replace(/\\/g, '/') : rawPath
  const encode = (p: string): string => p.split('/').map(encodeURIComponent).join('/')
  if (/^[A-Z]:\//i.test(slashed))
    return `file:///${slashed.slice(0, 2)}${encode(slashed.slice(2))}`
  if (slashed.startsWith('/'))
    return `file://${encode(slashed.replace(/^\/+/, '/'))}`
  return encode(slashed)
}

/**
 * Where a host finding is: the file its key names after the check (`ssh.root_login:/etc/ssh/
 * sshd_config`), or, for a check with no file, the key itself as a logical location.
 */
function findingLocation(findingKey: string): SarifLocation {
  const separator = findingKey.indexOf(':')
  const file = separator >= 0 ? findingKey.slice(separator + 1) : ''
  return file.startsWith('/') || /^[A-Z]:[\\/]/i.test(file)
    ? { physicalLocation: { artifactLocation: { uri: sarifArtifactUri(file) } } }
    : { logicalLocations: [{ fullyQualifiedName: findingKey, kind: 'resource' }] }
}

function sanitizeStixString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/'/g, '\\\'')
}

function ecosystemToPurlType(ecosystem: string): string {
  switch (ecosystem.toLowerCase()) {
    case 'dpkg': return 'deb'
    case 'rpm': return 'rpm'
    case 'apk': return 'apk'
    case 'homebrew': return 'brew'
    case 'npm': return 'npm'
    case 'pypi': return 'pypi'
    case 'go': return 'golang'
    case 'cargo': return 'cargo'
    case 'macos-app': return 'generic'
    default: return 'generic'
  }
}

/** Serialize malware file detections into a SARIF 2.1.0 log. */
export function detectionsToSarif(
  detections: Array<DetectionReport | ExportableDetection>,
  tool: ExportToolInfo = {},
): SarifLog {
  const rulesMap = new Map<string, SarifRule>()
  const results: SarifResult[] = []

  for (const d of detections) {
    const ruleId = `guardian/${d.source}/${d.signature}`
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: d.signature,
        shortDescription: { text: `Malware signature match: ${d.signature} (${d.source})` },
        defaultConfiguration: { level: toSarifLevel(d.severity) },
        properties: {
          source: d.source,
          severity: d.severity,
          tags: ['security', 'malware', d.source],
        },
      })
    }

    const containerNote = d.containerPath ? ` (inside ${d.containerPath})` : ''
    const hostNote = 'hostName' in d && d.hostName ? ` on ${d.hostName}` : ''
    results.push({
      ruleId,
      level: toSarifLevel(d.severity),
      message: {
        text: `Detected ${d.signature} (${d.severity}) at ${d.path}${containerNote}${hostNote}.`,
      },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: sarifArtifactUri(d.path) },
        },
      }],
      ...(d.sha256 ? { partialFingerprints: { sha256: d.sha256 } } : {}),
      properties: {
        source: d.source,
        severity: d.severity,
        action: d.action ?? 'reported',
        ...(d.containerPath ? { containerPath: d.containerPath } : {}),
        ...('hostName' in d && d.hostName ? { hostName: d.hostName } : {}),
      },
    })
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: tool.name ?? 'Guardian',
          version: tool.version ?? GUARDIAN_VERSION,
          informationUri: tool.informationUri ?? 'https://github.com/stacksjs/guardian',
          rules: [...rulesMap.values()],
        },
      },
      invocations: [{
        executionSuccessful: true,
        endTimeUtc: tool.timestamp ?? new Date().toISOString(),
      }],
      results,
    }],
  }
}

/** Serialize host security posture findings into a SARIF 2.1.0 log. */
export function findingsToSarif(
  findings: FindingReport[],
  tool: ExportToolInfo = {},
): SarifLog {
  const rulesMap = new Map<string, SarifRule>()
  const results: SarifResult[] = []

  for (const f of findings) {
    const ruleId = `guardian/host/${f.check}`
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: f.check,
        shortDescription: { text: f.title },
        defaultConfiguration: { level: toSarifLevel(f.severity) },
        properties: {
          category: f.category,
          severity: f.severity,
          ...(f.remediation ? { remediation: f.remediation } : {}),
        },
      })
    }

    results.push({
      ruleId,
      level: toSarifLevel(f.severity),
      message: {
        text: f.remediation ? `${f.title}. Remediation: ${f.remediation}` : f.title,
      },
      locations: [findingLocation(f.findingKey)],
      partialFingerprints: { findingKey: f.findingKey },
      properties: {
        category: f.category,
        severity: f.severity,
        ...(f.details ? { details: f.details } : {}),
      },
    })
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: tool.name ?? 'Guardian Host Audit',
          version: tool.version ?? GUARDIAN_VERSION,
          informationUri: tool.informationUri ?? 'https://github.com/stacksjs/guardian',
          rules: [...rulesMap.values()],
        },
      },
      invocations: [{
        executionSuccessful: true,
        endTimeUtc: tool.timestamp ?? new Date().toISOString(),
      }],
      results,
    }],
  }
}

/** Serialize CVE exposures into a CycloneDX 1.5 VEX JSON BOM. */
export function cveExposuresToCycloneDxVex(
  exposures: Array<CveExposureReport | ExportableCveExposure>,
  tool: ExportToolInfo = {},
): CycloneDxVexBom {
  const timestamp = tool.timestamp ?? new Date().toISOString()
  const componentMap = new Map<string, CycloneDxVexBom['components'][number]>()
  const vulnMap = new Map<string, CycloneDxVexBom['vulnerabilities'][number]>()

  for (const exp of exposures) {
    const purlType = ecosystemToPurlType(exp.ecosystem)
    const purl = `pkg:${purlType}/${encodeURIComponent(exp.package)}@${encodeURIComponent(exp.installedVersion)}`
    const bomRef = `${exp.ecosystem}:${exp.package}@${exp.installedVersion}`

    if (!componentMap.has(bomRef)) {
      componentMap.set(bomRef, {
        'type': exp.ecosystem === 'macos-app' ? 'application' : 'library',
        'bom-ref': bomRef,
        'name': exp.package,
        'version': exp.installedVersion,
        'purl': purl,
        'properties': [
          { name: 'guardian:ecosystem', value: exp.ecosystem },
          ...('hostName' in exp && exp.hostName ? [{ name: 'guardian:host', value: exp.hostName }] : []),
        ],
      })
    }

    const existingVuln = vulnMap.get(exp.cveId)
    if (existingVuln) {
      if (!existingVuln.affects.some(a => a.ref === bomRef))
        existingVuln.affects.push({ ref: bomRef })
    }
    else {
      vulnMap.set(exp.cveId, {
        id: exp.cveId,
        source: {
          name: 'NVD',
          url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(exp.cveId)}`,
        },
        ratings: [{
          severity: exp.severity,
          ...(typeof exp.cvss === 'number' ? { score: exp.cvss, method: 'CVSSv31' as const } : {}),
        }],
        affects: [{ ref: bomRef }],
        analysis: {
          state: exp.kev ? 'exploitable' : 'in_triage',
          detail: exp.kev
            ? 'Listed in CISA Known Exploited Vulnerabilities (KEV) catalog and present on active hosts.'
            : 'Detected in host package inventory by Guardian CVE audit.',
        },
        ...(exp.fixedVersion ? { recommendation: `Upgrade ${exp.package} to ${exp.fixedVersion} or newer.` } : {}),
        properties: [
          { name: 'cisa:kev', value: exp.kev ? 'true' : 'false' },
        ],
      })
    }
  }

  const components = [...componentMap.values()]
  const vulnerabilities = [...vulnMap.values()]
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.5.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    // From the whole of the BOM's content, so two different BOMs never share a serial number
    // (two exports in the same second with as many exposures did), and the same export repeated
    // keeps its own.
    serialNumber: `urn:uuid:${deterministicUuid(`cdx:${JSON.stringify([timestamp, components, vulnerabilities])}`)}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [{
          type: 'application',
          name: tool.name ?? 'Guardian',
          version: tool.version ?? GUARDIAN_VERSION,
        }],
      },
    },
    components,
    vulnerabilities,
  }
}

/** Serialize correlated Guardian incidents into a STIX 2.1 Bundle. */
export function incidentsToStixBundle(
  incidents: ExportableIncident[],
  tool: ExportToolInfo = {},
): StixBundle {
  const now = tool.timestamp ?? new Date().toISOString()
  const identityId = `identity--${deterministicUuid('guardian:identity:stacksjs')}`
  const objects: StixObject[] = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: now,
      modified: now,
      name: tool.name ?? 'Guardian Security Platform',
      identity_class: 'system',
    },
  ]

  for (const inc of incidents) {
    const created = inc.startedAt || inc.firstSeen || now
    const modified = inc.endedAt || inc.lastSeen || now
    const hostList = inc.hostNames ?? inc.hosts ?? []
    const ipList = inc.sourceIps ?? inc.sharedIps ?? []
    const hashList = inc.fileHashes ?? inc.sharedHashes ?? []
    const description = inc.summary ?? `${inc.title} across ${hostList.join(', ') || 'fleet'} (${inc.eventCount ?? 0} correlated events)`
    const incidentObjId = `incident--${deterministicUuid(`guardian:incident:${inc.id}`)}`

    objects.push({
      type: 'incident',
      spec_version: '2.1',
      id: incidentObjId,
      created,
      modified,
      created_by_ref: identityId,
      name: inc.title,
      description,
      labels: ['guardian-correlated', `severity:${inc.severity}`, ...hostList.map(h => `host:${h}`)],
    })

    for (const ip of ipList) {
      // STIX has a separate object type for each address family; anything else is no address.
      const family = isIP(ip)
      if (family === 0)
        continue
      const indicatorId = `indicator--${deterministicUuid(`guardian:ip:${inc.id}:${ip}`)}`
      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: indicatorId,
        created,
        modified,
        created_by_ref: identityId,
        name: `Malicious client IP ${ip}`,
        indicator_types: ['malicious-activity'],
        pattern: `[${family === 6 ? 'ipv6-addr' : 'ipv4-addr'}:value = '${sanitizeStixString(ip)}']`,
        pattern_type: 'stix',
        valid_from: created,
      })
      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${deterministicUuid(`guardian:rel:${indicatorId}:${incidentObjId}`)}`,
        created,
        modified,
        created_by_ref: identityId,
        relationship_type: 'indicates',
        source_ref: indicatorId,
        target_ref: incidentObjId,
      })
    }

    for (const hash of hashList) {
      const indicatorId = `indicator--${deterministicUuid(`guardian:sha256:${inc.id}:${hash}`)}`
      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: indicatorId,
        created,
        modified,
        created_by_ref: identityId,
        name: `Malware file hash ${hash.slice(0, 12)}`,
        indicator_types: ['malicious-activity'],
        pattern: `[file:hashes.'SHA-256' = '${sanitizeStixString(hash)}']`,
        pattern_type: 'stix',
        valid_from: created,
      })
      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${deterministicUuid(`guardian:rel:${indicatorId}:${incidentObjId}`)}`,
        created,
        modified,
        created_by_ref: identityId,
        relationship_type: 'indicates',
        source_ref: indicatorId,
        target_ref: incidentObjId,
      })
    }
  }

  return {
    type: 'bundle',
    id: `bundle--${deterministicUuid(`guardian:bundle:${now}:${JSON.stringify(objects)}`)}`,
    objects,
  }
}
