import { route } from '@stacksjs/router'

/**
 * Guardian's host API, mounted under `/api` (see app/Routes.ts).
 *
 * Hosts authenticate with their bearer credential (`host` middleware). Bodies are read with byte
 * limits; every batch endpoint is idempotent (see app/Guardian/ingest.ts). Feed distribution
 * (rule pack and CVE index, signed manifests, conditional requests) is in app/Guardian/feed.ts.
 */

// Every route a host calls with its credential has two limits. This route-level one runs before
// the `host` middleware, so it counts by client address; the per-credential one is HOST_LIMITS
// in app/Guardian/host-api.ts.
const ADDRESS_LIMIT = 6000

// Enrolment: exchange a single-use token for a host credential. The enrolment token in the body is
// the credential, and an agent is not a browser holding a CSRF cookie, so the CSRF check is off.
route.post('/hosts/enrol', 'Actions/Guardian/EnrolHostAction').parseBody(false).skipCsrf().rateLimit(10, 'minute')

// Operator actions: signed-in accounts holding the operator role (app/Middleware/Operator.ts).
// They sit outside `/api/operator`, so they name what that prefix sets for its own routes
// (app/Routes.ts): a limit per account, and no cached copy of the token or credential returned.
route.post('/hosts/enrolment-tokens', 'Actions/Guardian/CreateEnrolmentTokenAction').parseBody(false).middleware('cache.headers:no_store').middleware('throttle:600,1').middleware('auth').middleware('operator')

route.post('/hosts/{id}/rotate', 'Actions/Guardian/RotateHostCredentialAction').middleware('cache.headers:no_store').middleware('throttle:600,1').middleware('auth').middleware('operator')

route.post('/hosts/{id}/revoke', 'Actions/Guardian/RevokeHostAction').middleware('cache.headers:no_store').middleware('throttle:600,1').middleware('auth').middleware('operator')

// Ingest (enrolled hosts).
route.post('/ingest/heartbeat', 'Actions/Guardian/HeartbeatAction').parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

// Host control plane: poll queued commands, report command completion, and fetch effective policy.
route.get('/hosts/commands', 'Actions/Guardian/PollHostCommandsAction').middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/hosts/commands/{id}/ack', 'Actions/Guardian/AckHostCommandAction').parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.get('/hosts/policy', 'Actions/Guardian/HostPolicyAction').middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/ingest/scans', 'Actions/Guardian/IngestScansAction').parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/ingest/findings', 'Actions/Guardian/IngestFindingsAction').parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/ingest/cve', 'Actions/Guardian/IngestCveAction').parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

// WAF events: Guardian JSON (`{ "events": [...] }`) or zig-waf OCSF lines from ts-cloud's forwarder.
route.post('/ingest/waf', 'Actions/Guardian/IngestWafEventsAction').parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

// Feed distribution (enrolled hosts). Only the kinds `rules` and `cve` exist; anything else is 404.
// Limited per host credential, like the rest of the host API.

// The key a host pinned at enrolment, repeated so an agent can notice a rotation.
route.get('/feeds/key', 'Actions/Guardian/FeedKeyAction').middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.get('/feeds/{kind}/manifest', 'Actions/Guardian/FeedManifestAction').middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.get('/feeds/{kind}/blob', 'Actions/Guardian/FeedBlobAction').middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')
