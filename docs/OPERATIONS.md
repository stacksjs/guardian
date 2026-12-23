# Guardian Operations Runbook

This guide covers deploying, monitoring, and operating Guardian across fleets of Linux servers and macOS desktops.

## Architecture Overview

Guardian is the operator control plane and CLI/desktop wrapper for three standalone engines:

- `zig-anti-virus` (`zav` / `zavd`): low-memory file scanning, host posture checks, and CVE exposure auditing.
- `zig-waf`: federated web application firewall (`api-v1.json` contract) with detection-to-blocking graduation gates.
- `@stacksjs/malware`: Stacks framework upload/mail scanning integration.

Every host enrols once with a single-use token (`gde_...`) and authenticates thereafter with a per-host bearer credential (`gdh_...`, stored only as SHA-256 on the server). Quarantined file payloads stay on the host in a defanged `GDQR\x00\x01` vault container (`0600` permissions) and are never uploaded to the server.

## Access Control (RBAC)

Guardian separates operator mutations from read-only analyst and auditor visibility:

| Role | Guard | Access |
|---|---|---|
| `admin` (Operator) | `web` | Full dashboard reads + mutations (enrolment tokens, host revocation/rotation, remote commands, quarantine restore/delete, WAF graduation, virtual patches, alert channels, retention pruning, policy changes) |
| `auditor` | `web` | Read-only access to all `GET /api/operator/*` views, compliance posture reports, audit log archive, integrity verification, and Prometheus metrics; refused (`403`) on all mutations and enrolment token inventory |
| `viewer` | `web` | Same read-only visibility as `auditor`; mutating UI controls are automatically disabled |

The dashboard pages (`/dashboard/*`) carry the same rule as the API reads: a visitor who is not
signed in is sent to `/login`, and a signed-in account with none of these roles gets `403`.

Each host credential has its own request budget on every host route (heartbeat, command poll,
policy, ingest and feeds), so a fleet behind one address is never limited as a whole; a coarse
per-address flood guard sits in front of them. Each signed-in account may make 600 requests a
minute to `/api/operator`, counted per account, so operators sharing an office address do not
spend each other's budget; past it the API answers `429` with `Retry-After`.

Provision an operator or read-only analyst using the CLI:

```bash
./buddy user:add operator@example.com --role admin
./buddy user:add analyst@example.com --role viewer
./buddy user:add auditor@example.com --role auditor
```

## CLI Quick Reference

All commands work identically through the standalone `guardian` binary and `./buddy guardian:*`:

```bash
# Scan paths or piped stdin (exit codes: 0 clean, 1 low/info, 2 med/high, 3 critical,
# 4 error, including a file it could not read when it found nothing)
guardian scan /var/www/uploads --quarantine --report
guardian scan /var/www/uploads --format sarif
cat upload.bin | guardian scan - --json

# Host posture checks and CVE exposure audit
guardian host --deep --format sarif
guardian audit --format cyclonedx --report

# Local quarantine vault management (GDQR defanged blobs)
guardian quarantine ls
guardian quarantine restore <id> --yes --reason "Confirmed false positive"
guardian quarantine rm <id> --yes --reason "Confirmed malware"
guardian quarantine prune --days 30
guardian quarantine prune --include-orphans --yes   # also delete blobs no record names

# Autonomous host daemon (heartbeats, offline spool flush, remote commands)
guardian enrol https://guardian.example.com --token-stdin   # paste the gde_... token
guardian daemon install                          # writes, loads and starts the launchd agent or systemd unit
guardian daemon start --foreground --interval 30s
guardian daemon start --once --json

# Day-2 operational diagnostics
guardian doctor --json
```

`guardian enrol` reads the token from standard input with `--token-stdin`, or from
`GUARDIAN_ENROLMENT_TOKEN`; given as an argument it shows in the process list and shell history.
It refuses a server reached over plaintext http, which would carry the token and then the host's
credential in the clear, unless the server is on the same machine or `--allow-insecure-http` is
passed. The desktop app has no such override.

One daemon runs per data directory: `daemon start` and `daemon start --once` refuse while another
is running. `daemon.pid` records the daemon's pid and when it started, and `daemon stop` signals
that process only while the system still reports that start time, so it never signals a process
that has since been given the pid. It waits for the daemon to exit, and a daemon owned by another
user is left for that user or its service manager to stop.

`daemon install` writes the launchd agent or systemd unit and loads it: `launchctl bootstrap` into
your GUI session on macOS, `systemctl enable` and start on Linux. Reinstalling reloads the service
only when its file changed. `daemon uninstall` stops and unloads it before removing the file. With
`--service-dir` the file is written there and nothing is loaded. The systemd unit allows the daemon
768 MB before the kernel reclaims from it and 1 GB at most: a scan holds the file it scans, up to
the policy's 100 MB limit, in memory.

### Reports sent while the server is away

`--report` sends a scan, host check or audit to the server. When the server cannot take it, because
it is unreachable, times out, answers with a 5xx or a rate limit, or does not accept the host's
credential, the report is queued in the host's spool (`~/.guardian/spool/`), and the daemon sends
it later, waiting longer after each failed try, up to five minutes. A report the server refuses as
malformed, too large or invalid (400, 413 or 422) is never queued: the command prints why and exits
with 4. One already queued that the server refuses moves to `spool/rejected/`, where the 50 newest
are kept to be read. The spool holds 500 reports or 16 MiB; a report larger than that is refused,
and older reports are dropped to make room. `guardian doctor` warns about queued, refused and dropped
reports.

### Enrolment

An enrolment token lives from 1 to 720 hours (24 by default) and enrols one host. A host's name
and node id are its own: enrolling a name or node id another host holds is refused. The one
exception is a revoked host's name, which a new token enrols into that same host again, with a
new credential; the host keeps its history and node id, and the audit log records the return.

`DELETE /api/operator/hosts/{id}` removes a revoked host and everything it reported: scans,
detections, quarantine records, findings, exposures, WAF events, commands, virtual patches and
the policy assignments that name it. A host still enrolled is refused with a 409; revoke it
first. The audit entry records how many quarantined files were still held.

### Host policy and the daemon

A host enforces the server's policy, which `policy_sync` stores in `policy.json` in its data
directory, laid over the host's own `policy.local.json`. The local exclusions and suppressions are
kept, and every other field follows the server. The two are merged each time they are read, so a
change to `policy.local.json` applies without another sync. Guardian never writes that file, and
until the first sync, or when the server assigns no policy, it applies on its own. `guardian
doctor` fails when either file is invalid.

A host takes the policy assigned to it by id, else the one for its role, then its platform, then
the one for every host. Editing a policy queues a `policy_sync` for every host it governs, and
assigning or unassigning one queues it for the hosts whose policy that changes; a host with a sync
already waiting gets no second one. A host no assignment covers runs on its local policy alone. A
policy can be deleted only once nothing is assigned to it.

The daemon ticks every 30 seconds by default, give or take 10% so a fleet does not poll in step.
A tick never stops the loop: a failure is logged in that tick's summary and the next one runs.
Requests to the server time out after 30 seconds, and a feed update after five minutes. An
operator command's outcome is kept in `pending-acks.json` until the server has it, so a lost
acknowledgement is sent again instead of the command running twice. An outcome the server refuses
for good, because the command has expired or is unknown, is dropped. A scan the daemon died in the
middle of is reported as failed, not run again.

The daemon loads its signature database again when the file is replaced. If the new one cannot be
loaded, it keeps the one it has and the host shows as degraded on the hosts page, as does a host
with no database, which detects the EICAR test file only.

On the server, a command expires when no host collects it within a week, or when the host that
collected it has not reported on it within a day; revoking a host cancels what it had waiting.
Expired and cancelled commands are pruned with the finished ones after
`retention_host_commands_days`.

### Host checks and CVE audits

`guardian host` runs `zav host --json`, and `guardian audit` runs zav's `vulnerability.packages`
check against the CVE index: the one `guardian update` installed, verified with the key pinned
at enrolment, unless `--cve-index` and `--cve-key` name another. zav is `GUARDIAN_ZAV_BIN`, else
`zav` on `PATH`. Each run is stopped after ten minutes, with everything zav started.

A check that does not run is an error (exit 4) and nothing is reported to the server: zav missing
or failing, a timeout, output that is not a zav host report, or an audit with no CVE index.

`guardian host --report` also sends which checks ran to the end. A stored finding whose check ran
fully and no longer reports it is resolved, and a resolved finding reported again is open again.
A check that failed part-way, ran with reduced coverage or did not run resolves nothing, and a
finding that zav's own suppressions held back on the host stays as it is. A finding is open while
it is unresolved and no suppression is in force; a suppression past its expiry no longer counts.
The risk score, the overview, the host list, incidents and the compliance report all count open
findings this way.

### Scanning engine and fail-closed policy

The CLI, the daemon and the desktop agent scan in process with the zav engine and a compiled
signature database: `--db <path>` on `guardian scan`, or `GUARDIAN_ZAV_DB` for every command.
`zav compile` and `zav update` do not sign the database they write on a host, so say that you trust
it: `--allow-unsigned` on `guardian scan` and `guardian daemon` (install writes it into the
service), or `ZAV_ALLOW_UNSIGNED=1` for every command, as zav's own commands take it.

Without a database they fall back to a baseline that knows only the EICAR test file and detects
no real malware. `guardian status` and `guardian doctor` report that as degraded coverage, and the
desktop app and its menu bar item say that malware detection is off and why.

The desktop app has the engine inside it and, opened from Finder, sees no shell variables, so it
looks for the database in two places:

1. `/Library/Application Support/Guardian/zav/guardian.zavdb`, which only an administrator can write
2. `~/Library/Application Support/Guardian/zav/guardian.zavdb`

It uses the first one there is, and "Reload signatures" under Updates picks up one added later. A
database that is not signed is refused until the user accepts it under Updates, which also offers to
require a signed one again. Accept one only if you compiled it yourself: any program the user runs
can write to the second place. `GUARDIAN_ZAV_DB` still comes first when the app is started with it.

When a database is configured but cannot be used (the engine library is missing or the database
fails its signature check), a fail-closed policy (`failClosed`, on by default) refuses to scan
instead of falling back: `guardian scan` exits 4, the daemon reports the reason in its heartbeat
and fails `scan_now` commands, and the desktop agent turns real-time protection off. With
`failClosed: false` the engine falls back to the baseline and reports why.

A restore rescans the held file first. Only a real engine can call a file clean, so on the baseline
a restore needs the signature override (`--override`) even when nothing matches.

## Health, Metrics, and OpenAPI

- **Readiness probe:** `GET /api/health` is public and returns only `{ status, timestamp }`: `200` (`ok`) when the database answers and `503` (`unhealthy`) when it does not. It touches nothing else, so load balancers can poll it freely.
- **Detailed health:** `GET /api/operator/health` (requires `viewer`, `auditor`, or `operator` auth) adds the feed key state, host and stale host counts, and WAF controller reachability. It returns `status: degraded` when a configured controller is unreachable or hosts are stale. The controller probe result is reused for 30 seconds.
- **Prometheus scrape endpoint:** `GET /api/operator/metrics` (`text/plain; version=0.0.4`, requires `viewer`, `auditor`, or `operator` auth) exports:
  - `guardian_fleet_score`
  - `guardian_hosts_total{state}`
  - `guardian_detections_total{severity,source}`
  - `guardian_quarantine_held`
  - `guardian_cve_exposures_total{kev}`
  - `guardian_waf_events_total{action}`
  - `guardian_feed_age_seconds{kind,name}`
- **Machine-readable API schema:** `GET /api/openapi.json` serves the OpenAPI 3.1.0 specification covering all public, host ingest, feed, and operator endpoints.

## Standard Security Exports & Compliance

`GET /api/operator/detections` answers one page, newest first: `limit` (default 200, at most
1000) and `before`, the `nextBefore` of the previous page, which is null on the last one. Grouped by
signature, the groups count every match. The CSV and SARIF exports hold every match, whatever the
page; the CSV is streamed.

Every response under `/api/operator`, these exports included, is sent with
`Cache-Control: no-store`, so no browser or proxy cache keeps fleet data.

- **SARIF 2.1.0:** `GET /api/operator/detections?format=sarif`, `guardian scan --format sarif`, `guardian host --format sarif`
- **CycloneDX 1.5 VEX:** `GET /api/operator/cves?format=cyclonedx`, `guardian audit --format cyclonedx`
- **STIX 2.1 Bundle:** `GET /api/operator/incidents?format=stix`
- **Executive Posture Report:** `GET /api/operator/reports/posture` (JSON) or `?format=markdown` (SOC2/ISO-27001 evidence)
- **Audit Log Archive & Integrity:** `GET /api/operator/audit-logs/archive` (NDJSON with `X-Guardian-Archive-SHA256` digest header) and `GET /api/operator/audit-logs/integrity` (the audit hash chain checked entry by entry)

### The audit log's hash chain

Each audit entry is written with its place in a hash chain and a SHA-256 hash over everything it
holds (actor, action, target, reason, metadata, time and id) and the hash of the entry before it,
in the framework's audit chain format. The chain's head, the newest place and hash, is kept beside
it. `GET /api/operator/audit-logs/integrity` checks every entry against its stored hash and the
chain against its head: `chain.status` is `ok`, or `broken` with `chain.break` naming the first
entry that was edited or is missing, and `chain.outside` counting entries written outside the
chain. Entries written before the chain existed join it, oldest first, with the next entry.

The database also refuses to change an entry that is in the chain, and to delete or replace any
entry, with `audit_logs is append-only`. That stops a mistake, a bug or an injected query. It does
not stop whoever owns the database: on Postgres the table's owner can truncate it or switch the
triggers off, and on SQLite anyone who can write the file can drop them. So the check still matters.

The check finds an entry changed through the database, but someone who can rewrite the database
can also rewrite every hash after the entry they change. To catch that, record
`chainDigestSha256` (the head's hash) and `chain.head.seq` somewhere the database cannot reach,
such as a ticket or a write-once store, on a schedule. A later check must show the entry at that
place with that same hash (each archive line carries `chainSeq` and `chainHash`); if it does not,
the log was rewritten.

## Operator Settings

`PATCH /api/operator/settings` saves the whole change or none of it: an unknown setting, a value
of the wrong type or one out of range is refused with every problem named. The stale-host
threshold is 2 to 10080 minutes, the correlation window 1 to 1440 minutes, each retention window
1 to 3650 days and the retention batch 1 to 5000 rows.

The zig-waf controller token and the MalwareBazaar key are stored encrypted with `APP_KEY` and
never returned. A secret stored in plaintext by an earlier version is encrypted as it is next
read. After rotating `APP_KEY`, list the old key in `APP_PREVIOUS_KEYS` until the secrets have
been read once, or enter them again. The controller token is sent only over https or to this
machine: a plain http controller URL elsewhere is refused while a token is set.

With `APP_ENV=production` the server does not boot unless `APP_KEY` is a real key: set, not a
placeholder, and at least 32 bytes (`./buddy key:generate` writes one). There is no default key,
since a default would be the same published key on every install that forgot to set one.

Guardian believes `X-Forwarded-For` and similar headers only from a proxy on the same machine.
Behind a load balancer elsewhere, list its addresses or ranges in `TRUSTED_PROXIES`
(comma-separated); otherwise every request appears to come from the balancer. In production the
session cookie is always sent with `Secure`.

## Alert Webhooks and SSRF Safety

Alert webhooks sign every delivery with HMAC-SHA256 using `X-Guardian-Timestamp` and `X-Guardian-Signature: sha256=<hex>` over `${timestamp}.${rawBody}`:

```ts
import crypto from 'node:crypto'

function verifyGuardianWebhook(secret: string, timestamp: string, rawBody: string, header: string): boolean {
  const expected = `sha256=${crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex')}`
  const a = Buffer.from(expected, 'utf8')
  const b = Buffer.from(header, 'utf8')
  return a.length === b.length && crypto.timingSafeEqual(a, b)
}
```

Outbound URLs for alert webhooks and the `zig-waf` controller are validated by `app/Guardian/url-safety.ts`: non-HTTP(S) schemes, embedded credentials, link-local ranges (`169.254.0.0/16`, `fe80::/10`), and cloud instance metadata hosts are unconditionally rejected.

Each connection is checked again where it is made (`app/Guardian/outbound.ts`):

- Every address the hostname resolves to is classified, and the socket connects to the address that was checked, so DNS rebinding cannot swap in another one.
- Redirects are never followed. A webhook that redirects is a failed delivery.
- Each attempt has a deadline and a capped response size.

Webhooks to private and loopback ranges are refused unless `GUARDIAN_ALLOW_PRIVATE_WEBHOOKS=true`. The controller, which usually sits on a private network, may use them.

## Email Alerts

Email channels send through the framework mailer (`MAIL_MAILER`, `MAIL_FROM_ADDRESS`, and that driver's credentials; see `config/email.ts`). A delivery is recorded as delivered only when the mailer accepts the message, and never with `MAIL_MAILER=log`, which sends nothing; a refused or failed send is retried and then recorded as failed with the mailer's error. A channel takes exactly one plain address.

## Scheduled Maintenance Jobs

Registered in `app/Scheduler.ts` (`onOneServer`, `withoutOverlapping`):

- `RebuildCveIndex` (`17 */6 * * *`): rebuilds and publishes the signed CVE index when a feed signing key is present.
- `PruneTelemetry` (`35 2 * * *`): prunes expired `waf_events`, `scans`, `detections`, and completed `host_commands` in bounded batches while preserving held quarantine detections, active commands, and immutable `audit_logs`.
- `SweepSecurityAlerts` (`*/15 * * * *`): dispatches deduplicated alerts for stale active hosts and newly correlated cross-engine incidents.
