/**
 * Machine-readable OpenAPI 3.1.0 specification for Guardian's host ingest, feed distribution,
 * operational telemetry, and operator/viewer control-plane APIs (#63).
 */
import { GUARDIAN_VERSION } from '../../packages/core/src/version'

type SecurityReq = Array<Record<string, string[]>>

function op(
  summary: string,
  tag: string,
  security: SecurityReq,
  extra: Record<string, unknown> = {},
) {
  return {
    tags: [tag],
    summary,
    security,
    responses: {
      200: { description: 'Success' },
      ...(security.length > 0 ? { 401: { description: 'Unauthenticated' }, 403: { description: 'Forbidden' } } : {}),
    },
    ...extra,
  }
}

const PUBLIC: SecurityReq = []
const HOST_AUTH: SecurityReq = [{ hostBearer: [] }]
const VIEWER_AUTH: SecurityReq = [{ viewerSession: [] }]
const OPERATOR_AUTH: SecurityReq = [{ operatorSession: [] }]

export function buildGuardianOpenApiSpec() {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Guardian Security Platform API',
      version: GUARDIAN_VERSION,
      description: 'Host telemetry ingest, signed feed distribution, operational telemetry, and operator/viewer control plane for Guardian.',
      license: { name: 'MIT' },
    },
    servers: [{ url: '/', description: 'Current Guardian server' }],
    tags: [
      { name: 'Observability', description: 'Readiness probes, Prometheus metrics, and OpenAPI schema' },
      { name: 'Host Ingest', description: 'Enrolment, heartbeats, telemetry ingest, host commands, and signed feeds' },
      { name: 'Operator Control Plane', description: 'Dashboard queries, exports, quarantine, policies, WAF federation, alerts, retention, and compliance reports' },
    ],
    components: {
      securitySchemes: {
        hostBearer: {
          type: 'http',
          scheme: 'bearer',
          description: 'Per-host credential issued during single-use enrolment (`gdh_...`).',
        },
        operatorSession: {
          type: 'apiKey',
          in: 'cookie',
          name: 'stacks_session',
          description: 'Authenticated session holding the Guardian operator (`admin`) role.',
        },
        viewerSession: {
          type: 'apiKey',
          in: 'cookie',
          name: 'stacks_session',
          description: 'Authenticated session holding `viewer`, `auditor`, or `operator` role.',
        },
      },
      schemas: {
        Readiness: {
          type: 'object',
          required: ['status', 'timestamp'],
          properties: {
            status: { type: 'string', enum: ['ok', 'unhealthy'] },
            timestamp: { type: 'string', format: 'date-time' },
          },
        },
        HealthReport: {
          type: 'object',
          required: ['status', 'timestamp', 'checks'],
          properties: {
            status: { type: 'string', enum: ['ok', 'degraded', 'unhealthy'] },
            timestamp: { type: 'string', format: 'date-time' },
            checks: { type: 'object' },
          },
        },
        HostCommandRequest: {
          type: 'object',
          required: ['kind'],
          properties: {
            kind: { type: 'string', enum: ['scan_now', 'feed_update', 'policy_sync'] },
            payload: { type: 'object' },
            reason: { type: 'string' },
          },
        },
        AlertChannelRequest: {
          type: 'object',
          required: ['name', 'kind'],
          properties: {
            name: { type: 'string' },
            kind: { type: 'string', enum: ['webhook', 'slack', 'email'] },
            enabled: { type: 'boolean' },
            url: { type: 'string', format: 'uri' },
            secret: { type: 'string' },
            emailTo: { type: 'string', format: 'email' },
          },
        },
      },
    },
    paths: {
      '/api/health': {
        get: op('Public readiness probe: database reachable (200 ok) or not (503 unhealthy), nothing else', 'Observability', PUBLIC, {
          responses: {
            200: {
              description: 'Database reachable',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/Readiness' } } },
            },
            503: { description: 'Database unavailable' },
          },
        }),
      },
      '/api/openapi.json': {
        get: op('Return Guardian OpenAPI 3.1.0 specification', 'Observability', PUBLIC),
      },

      // Host enrolment, ingest, commands, and feeds (routes/guardian.ts)
      '/api/hosts/enrolment-tokens': {
        post: op('Mint a single-use host enrolment token', 'Host Ingest', OPERATOR_AUTH),
      },
      '/api/hosts/enrol': {
        post: op('Exchange a single-use enrolment token for a long-lived host credential', 'Host Ingest', PUBLIC),
      },
      '/api/hosts/{id}/rotate': {
        post: op('Rotate an enrolled host credential', 'Host Ingest', OPERATOR_AUTH),
      },
      '/api/hosts/{id}/revoke': {
        post: op('Revoke an enrolled host credential immediately', 'Host Ingest', OPERATOR_AUTH),
      },
      '/api/hosts/commands': {
        get: op('Poll pending operator commands for the authenticated host', 'Host Ingest', HOST_AUTH),
      },
      '/api/hosts/commands/{id}/ack': {
        post: op('Acknowledge completion or failure of a host command', 'Host Ingest', HOST_AUTH),
      },
      '/api/hosts/policy': {
        get: op('Fetch effective scanning policy and active finding suppressions for this host', 'Host Ingest', HOST_AUTH),
      },
      '/api/ingest/heartbeat': {
        post: op('Report host liveness, agent/database versions, and protection posture', 'Host Ingest', HOST_AUTH),
      },
      '/api/ingest/scans': {
        post: op('Idempotently ingest scan summaries and detections', 'Host Ingest', HOST_AUTH),
      },
      '/api/ingest/findings': {
        post: op('Upsert host posture findings by stable findingKey; with completedChecks, resolve the ones those checks no longer report. ageSeconds is how long the host held the report, so a late one never undoes a later run', 'Host Ingest', HOST_AUTH),
      },
      '/api/ingest/cve': {
        post: op('Replace host CVE exposure inventory for an inventory run; one older (by ageSeconds) than the stored inventory changes nothing', 'Host Ingest', HOST_AUTH),
      },
      '/api/ingest/waf': {
        post: op('Append deduplicated zig-waf JSON or OCSF 6004 audit events', 'Host Ingest', HOST_AUTH),
      },
      '/api/feeds/key': {
        get: op('Fetch Ed25519 public key and key id used to sign Guardian feeds', 'Host Ingest', HOST_AUTH),
      },
      '/api/feeds/{kind}/manifest': {
        get: op('Fetch signed manifest for rules or cve feed (supports If-None-Match)', 'Host Ingest', HOST_AUTH),
      },
      '/api/feeds/{kind}/blob': {
        get: op('Download signed feed blob (supports If-Match / If-None-Match)', 'Host Ingest', HOST_AUTH),
      },

      // Operator & Viewer Control Plane (routes/operator.ts)
      '/api/operator/me': {
        get: op('Return signed-in user role and mutation capability', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/health': {
        get: op('Detailed health: database, feed key, host staleness and WAF controller reachability (200 ok/degraded, 503 on database failure)', 'Observability', VIEWER_AUTH, {
          responses: {
            200: {
              description: 'Database reachable',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/HealthReport' } } },
            },
            503: { description: 'Database unavailable' },
          },
        }),
      },
      '/api/operator/metrics': {
        get: op('Prometheus text exposition format (0.0.4) fleet gauges', 'Observability', VIEWER_AUTH),
      },
      '/api/operator/overview': {
        get: op('Fleet posture score, host states, trends, feeds, and top incidents', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/search': {
        get: op('Search across hosts, detections, CVEs, findings, WAF events, and audit logs', 'Operator Control Plane', VIEWER_AUTH, {
          parameters: [
            { name: 'q', in: 'query', required: true, schema: { type: 'string', minLength: 2 } },
            { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 50 } },
          ],
        }),
      },
      '/api/operator/detections': {
        get: op('Filter malware detections across fleet or export as CSV / SARIF 2.1.0', 'Operator Control Plane', VIEWER_AUTH, {
          parameters: [
            { name: 'format', in: 'query', schema: { type: 'string', enum: ['json', 'csv', 'sarif'] } },
            { name: 'severity', in: 'query', schema: { type: 'string' } },
            { name: 'source', in: 'query', schema: { type: 'string' } },
            { name: 'groupBy', in: 'query', schema: { type: 'string', enum: ['signature'] } },
            { name: 'hostId', in: 'query', schema: { type: 'integer', minimum: 1 } },
            { name: 'signature', in: 'query', description: 'Matches anywhere in the signature, ignoring case', schema: { type: 'string' } },
            { name: 'sha256', in: 'query', description: 'Matches anywhere in the hash, ignoring case', schema: { type: 'string' } },
            { name: 'since', in: 'query', schema: { type: 'string', format: 'date-time' } },
            { name: 'until', in: 'query', schema: { type: 'string', format: 'date-time' } },
            { name: 'limit', in: 'query', description: 'Detections in one JSON page; exports hold every match', schema: { type: 'integer', minimum: 1, maximum: 1000, default: 200 } },
            { name: 'before', in: 'query', description: 'The nextBefore of the previous page', schema: { type: 'integer', minimum: 1 } },
          ],
        }),
      },
      '/api/operator/detections/{id}': {
        get: op('Inspect a single detection with scan, quarantine, and related events', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/quarantine': {
        get: op('List quarantine items across enrolled hosts, newest first', 'Operator Control Plane', VIEWER_AUTH, {
          parameters: [
            { name: 'state', in: 'query', schema: { type: 'string', enum: ['held', 'restored', 'deleted'] } },
            { name: 'hostId', in: 'query', schema: { type: 'integer', minimum: 1 } },
            { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 1000, default: 200 } },
            { name: 'before', in: 'query', description: 'The nextBefore of the previous page', schema: { type: 'integer', minimum: 1 } },
          ],
        }),
      },
      '/api/operator/quarantine/restore': {
        post: op('Queue confirmed restore commands for held quarantine items', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/quarantine/delete': {
        post: op('Queue confirmed permanent-delete commands for quarantine items', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/hosts': {
        get: op('List enrolled hosts with risk scores and liveness states', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/hosts/enrolment-tokens': {
        get: op('List active, used, and expired enrolment tokens', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/hosts/enrolment-tokens/{id}': {
        delete: op('Revoke an unused enrolment token', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/hosts/{id}': {
        get: op('Inspect host detail, score penalties, categorized findings, and recent commands', 'Operator Control Plane', VIEWER_AUTH),
        delete: op('Permanently remove a host and its child telemetry records', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/hosts/{id}/commands': {
        get: op('List recent remote command history for a host', 'Operator Control Plane', VIEWER_AUTH),
        post: op('Queue an on-demand scan_now, feed_update, or policy_sync command', 'Operator Control Plane', OPERATOR_AUTH, {
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/HostCommandRequest' } } },
          },
        }),
      },
      '/api/operator/findings/{id}/suppress': {
        post: op('Suppress a host finding with required reason and optional expiry', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/findings/{id}/unsuppress': {
        post: op('Remove a finding suppression and trigger host policy sync', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/cves': {
        get: op('List CVE exposures KEV-first or export CycloneDX 1.5 VEX JSON', 'Operator Control Plane', VIEWER_AUTH, {
          parameters: [
            { name: 'format', in: 'query', schema: { type: 'string', enum: ['json', 'cyclonedx'] } },
            { name: 'kev', in: 'query', schema: { type: 'boolean' } },
            { name: 'cve', in: 'query', schema: { type: 'string' } },
            { name: 'ecosystem', in: 'query', schema: { type: 'string' } },
            { name: 'limit', in: 'query', description: 'Exposures in one JSON page; the export holds every match', schema: { type: 'integer', minimum: 1, maximum: 1000, default: 200 } },
            { name: 'offset', in: 'query', description: 'The nextOffset of the previous page', schema: { type: 'integer', minimum: 1 } },
          ],
        }),
      },
      '/api/operator/cves/propose-patches': {
        post: op('Generate detection-mode virtual patch proposals for a host', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/virtual-patches/{id}/approve': {
        post: op('Approve and roll out a virtual patch to federated zig-waf controller', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/virtual-patches/{id}/rollback': {
        post: op('Roll back an active virtual patch', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/waf/overview': {
        get: op('WAF event overview and per-site graduation checklists', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/waf/fleet': {
        get: op('Live federated zig-waf fleet node inventory mapped to Guardian hosts', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/waf/sites/{site}/exclusions': {
        post: op('Add a validated false-positive exclusion rule for a site', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/waf/sites/{site}/checklist': {
        patch: op('Update WAF blocking graduation checklist gates for a site', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/waf/sites/{site}/graduate': {
        post: op('Graduate a site from detection to blocking mode after all 4 gates pass', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/waf/sites/{site}/rollback': {
        post: op('Immediately roll a site back to detection mode', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/incidents': {
        get: op('List cross-engine correlated incidents or export as STIX 2.1 bundle', 'Operator Control Plane', VIEWER_AUTH, {
          parameters: [
            { name: 'format', in: 'query', schema: { type: 'string', enum: ['json', 'stix'] } },
          ],
        }),
      },
      '/api/operator/feeds': {
        get: op('List signature feeds and MalwareBazaar opt-in status', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/feeds/malwarebazaar': {
        post: op('Configure opt-in MalwareBazaar enrichment with terms acceptance', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/policies': {
        get: op('List scanning policies and fleet assignments', 'Operator Control Plane', VIEWER_AUTH),
        post: op('Create a scanning policy', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/policies/simulate': {
        post: op('Dry-run file paths and finding keys against a saved or candidate policy', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/policies/{id}': {
        put: op('Update a scanning policy and queue host policy syncs', 'Operator Control Plane', OPERATOR_AUTH),
        delete: op('Delete a scanning policy that is not assigned', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/policies/{id}/diff': {
        post: op('Preview field-level changes before saving a policy', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/policies/{id}/assign': {
        post: op('Assign a policy to a host, role, platform, or all hosts', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/policies/{id}/assignments/{assignmentId}': {
        delete: op('Remove a policy assignment and queue syncs for the hosts it governed', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/settings': {
        get: op('Read public-safe Guardian operator settings (secrets redacted)', 'Operator Control Plane', VIEWER_AUTH),
        patch: op('Update Guardian operator and retention settings', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/audit-logs': {
        get: op('Query immutable operator audit trail', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/audit-logs/archive': {
        get: op('Download NDJSON archival snapshot of immutable audit logs with SHA-256 digest header', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/audit-logs/integrity': {
        get: op('Check every audit log entry against its stored hash chain and report the chain head', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/retention': {
        get: op('Inspect telemetry retention windows and Postgres monthly partition DDL', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/retention/prune': {
        post: op('Trigger an immediate bounded telemetry retention pruning pass', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/reports/posture': {
        get: op('Export executive compliance posture report in JSON or Markdown', 'Operator Control Plane', VIEWER_AUTH, {
          parameters: [
            { name: 'format', in: 'query', schema: { type: 'string', enum: ['json', 'markdown'] } },
          ],
        }),
      },
      '/api/operator/alerts': {
        get: op('List configured alert channels (secrets and destination URLs redacted to their host), rules, and recent deliveries', 'Operator Control Plane', VIEWER_AUTH),
      },
      '/api/operator/alerts/channels': {
        post: op('Create or update an alert notification channel (SSRF-validated)', 'Operator Control Plane', OPERATOR_AUTH, {
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/AlertChannelRequest' } } },
          },
        }),
      },
      '/api/operator/alerts/channels/{id}': {
        patch: op('Enable, disable, or update an alert channel', 'Operator Control Plane', OPERATOR_AUTH),
        delete: op('Delete an alert channel', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/alerts/channels/{id}/test': {
        post: op('Send a test alert notification through a channel', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/alerts/rules': {
        post: op('Create or update an alert routing and cooldown rule', 'Operator Control Plane', OPERATOR_AUTH),
      },
      '/api/operator/alerts/sweep': {
        post: op('Run an on-demand stale-host and correlated incident alert sweep', 'Operator Control Plane', OPERATOR_AUTH),
      },
    },
  }
}
