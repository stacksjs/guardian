# Guardian Program Qualification Report (`P13.01`)

This report consolidates measured memory, throughput, latency, parity, live production cutover, desktop, and ecosystem gate evidence for the Guardian program (`stacksjs/guardian#45`).

> **Release status:** Release candidates are prepared and verified below. Per project policy (`AGENTS.md`), **no public 1.0 release has been cut**; maintainer approval is required before publishing any 1.0 release.

## 1. Engine Performance and Memory Qualification (`zavd` vs `clamd`)

All engine figures come from committed result files in `zig-utils/zig-anti-virus` (`bench/results/`, `docs/experiments/`) and live production measurements taken directly from `/proc/<pid>/smaps_rollup` and `systemd` cgroup accounting on Linux 6.8 (`x86_64`) before and after cutover.

| Metric | Program Target | `zavd` Measured | `clamd` Baseline / Live | Gate | Evidence |
|---|---:|---:|---:|---|---|
| Live Linux 6.8 production daemon (3,641,390 compiled ClamAV signatures, 294 MiB `.zavdb`) | <= 24 MiB idle | **4.09 MiB** idle / **4.87 MiB** post-scan `Private_Dirty` (17.87 MiB RSS, 16.33 MiB PSS, 0 kB swap) | **1,187.15 MiB** (`clamav-daemon`, same host) | **PASS** (244x lower private-dirty; > 1.15 GiB RAM reclaimed) | `pantry-pm/pantry#364`, `mail-os/mail#24`, `stacksjs/guardian#44` |
| Idle private-dirty memory (16 workers, macOS arm64, `ReleaseFast`) | <= 24 MiB | **5.22 MiB** (5.95 MiB RSS) | 1,200 to 4,000 MiB | **PASS** | `zig-anti-virus/docs/experiments/E5-memory.md` |
| Nominal mixed-load private-dirty (8 clients, 8,892 scans, 0 errors) | <= 64 MiB | **22.11 MiB** (23.08 MiB RSS) | 1,500 to 4,500 MiB | **PASS** | `zig-anti-virus/docs/experiments/E5-memory.md` |
| Peak 16-worker pressure (16 clients x 2 MiB streams, 445 scans, 0 errors) | bounded | **30.88 MiB** (49.53 MiB RSS) | > 2 GiB | **PASS** | `zig-anti-virus/docs/experiments/E5-memory.md` |
| Per-worker memory under load, full ClamAV database (1 to 16 workers) | bounded | **+3.19 MiB** (macOS) / **+3.23 MiB** (aarch64 Linux) private-dirty per added worker; idle workers now trim after 1 s with nothing queued: **2.46 MiB** / **2.42 MiB** per worker 15 s after a load (from 2.91 / 2.94 MiB) | N/A | **PASS** | `zig-anti-virus/docs/experiments/E5-memory.md` (sections "Per-worker memory" and "After the idle trim") |
| 100 consecutive live `RELOAD`s under sustained load (delta) | <= 2 MiB | **+1.45 MiB** (30.86 -> 32.31 MiB, 100/100 ok, 0 scan errors) | 2x spike (2.5 to 8 GiB) | **PASS** | `zig-anti-virus/docs/experiments/E5-memory.md` |
| 1,000 concurrent 1 MiB `INSTREAM`s (1 GiB total in flight) | 0 failures | **1000/1000 OK**, **31.41 MiB** private-dirty (32.38 MiB RSS) | > 1 GiB / drops | **PASS** | `zig-anti-virus/docs/experiments/E14-concurrency.md` |
| `INSTREAM` single-stream latency (p50 / p99, mixed corpus) | bounded | **0.95 ms** p50 / **9.06 ms** p99 | 20 to 150 ms | **PASS** | `zig-anti-virus/docs/experiments/E14-concurrency.md` |
| Startup to `PING` (warm cache) | < 50 ms | **13.3 ms** | 8,000 to 25,000 ms | **PASS** | `zig-anti-virus/bench/harness.zig` |
| Full ClamAV CVD compile time (`main.cvd` + `daily.cld` + `bytecode.cvd`) | offline | **26.3 s** (3,641,109 sigs -> 294 MiB `.zavdb`) | N/A (parsed in RAM every start) | **PASS** | Live Linux 6.8 host (`v0.5.3`) |
| Differential parity vs `clamscan --bytecode=no` (libclamav 1.5.4) | >= 99.5%, 0 FP | **100.0%** (129 cases, 3,562 checks, 0 FP) | baseline | **PASS** | `zig-anti-virus/docs/experiments/E9-parity.md` |
| Warm rescan speedup and hardened Linux cache (`ScanCache`, `P6.40`) | >= 20x, < 2 MiB dirty, 0 stale CLEAN | **170.1x** Linux 7.0 `ext4` (`335.90 -> 1.97 ms`) / **67.5x** macOS APFS; 10k-file `strace` **`50,023 -> 20` syscalls** (`10,000/10,000` hits); **`+2,044 KiB` (< 2 MiB)** `Private_Dirty` vs `+16,388 KiB` control; `ext4`/`XFS`/`btrfs` write-notify **PASS**; **58/58** `ReleaseSafe` cache tests **PASS** | N/A | **PASS** | `zig-anti-virus/docs/experiments/E10-scan-cache.md`, `zig-utils/zig-anti-virus#127` |
| Linux `fanotify` permission overhead (uncached / cached, p99) | <= 100 us / <= 20 us | **+0.25 us** / **+0.00 us** | N/A | **PASS** | `zig-anti-virus/docs/experiments/E11-fanotify-latency.md` |
| Desktop macOS agent (`Guardian.app` + FSEvents) | live detection, low RAM | **13.5 MiB** startup / **26.8 MiB** post-scan RSS; **714.8 MB/s** scan throughput (25 MiB, 100 files, 0 FP); **103 ms** plain / **102 ms** zipped EICAR quarantine | N/A | **PASS** | `stacksjs/guardian#42` |

## 2. Live Production Cutover Verification (`P12.07`, `P12.08`, `P12.15`)

A single `zavd` (`v0.5.3`), running as its own unprivileged user and updating its signatures hourly, serves both production services on one Linux 6.8 host. Its local socket is open only to that user's group, which each service joins:

- **Pantry Registry (`pantry-pm/pantry#364`, closed):**
  - The registry's readiness endpoint reports `status: "ready"`, `malwareScanning.ready: true`, `version: "zav 0.1.1/1161257861633920988"`.
  - Live EICAR tarball publish (`POST /publish`): rejected with **HTTP 422** `MALWARE_DETECTED` (`verdict: "blocked"`, `signature: "Eicar-Test-Signature"`, **21 ms**), zero stored metadata/tarball (`404`/`404`).
  - Live scanner-outage fail-closed rehearsal (socket temporarily hidden): rejected with **HTTP 503** `MALWARE_SCAN_UNAVAILABLE` (`retryable: true`, **5 ms**), zero writes (`404`/`404`), immediate recovery to `ready: true`.
  - `clamav-daemon.service` and `clamav-daemon.socket` stopped and disabled, reclaiming > 1.15 GiB of host memory.
- **Mail Server (`mail-os/mail#24`, closed):**
  - The mail server scans through zavd's local socket and refuses mail when it cannot scan (fail-closed).
  - Authenticated SMTP submission (STARTTLS 587) with EICAR attachment: rejected (`554 5.7.1 Message rejected by malware scanner: Eicar-Test-Signature`).
  - Authenticated SMTP submission (STARTTLS 587) with clean message: accepted and verified delivered to `INBOX` over IMAPS (993).
  - Authenticated IMAP `APPEND` (IMAPS 993) with EICAR attachment: refused (`NO Message rejected by malware scanner`), `INBOX` unchanged.
  - Zero daemon restarts (`NRestarts=0`) after eliminating a `ReleaseFast` stack overflow in `fmt.scan.walkFormat` (`837.9 KiB -> 21.8 KiB`, 38.4x reduction, `zig-utils/zig-anti-virus#129`).

## 3. Phase Gate Inventory

| Phase / Key | Repository and Issue | Summary | Status |
|---|---|---|---|
| `P2.20` | `zig-utils/zig-mime#8` | `zig-mime` `v0.1.2` released without `zig-bench` in consumer fetches | Closed |
| `P3.15` | `zig-utils/zig-anti-virus#17` | Full ClamAV hash signature compilation and raw file scanning | Closed |
| `P5.18` | `zig-utils/zig-anti-virus#56` | CAB, CHM, NSIS, ISO9660, and DMG container parsers | Closed |
| `P5.19` | `zig-utils/zig-anti-virus#57` | UPX unpacker (PE/ELF/Mach-O) and container coverage | Closed |
| `P6.23` | `zig-utils/zig-anti-virus#81` | `zav` / `zavd` daemon, C ABI, and `@zig-utils/anti-virus` TypeScript package | Closed |
| `P6.40` | `zig-utils/zig-anti-virus#127` | Hardened persisted scan cache (descriptor keys, engine identity, CAS seqlock, mount-class gate, writer admission, `< 2 MiB` `Private_Dirty`, 10k `strace` `50,023 -> 20`, `ext4`/`XFS`/`btrfs` write-notify, 58/58 Linux `ReleaseSafe` tests) | Closed |
| `P7.19` | `zig-utils/zig-anti-virus#100` | Host, CVE, and watch layers verified on Linux and macOS | Closed |
| `P8.13` to `P8.25` | `stacksjs/stacks#3335`, `#3336`; `ts-broadcasting#159`; `ts-sftp#22`; `ts-git-lfs#1`; `ts-backups#1890`; `ts-images#1955`; `rpx#2278`; `zig-sftp#1`; `ts-heic#22`; `ts-avif#35`; `ts-videos#1004` | Framework `@stacksjs/malware` and ecosystem scan hooks | All Closed |
| `P9.32`, `P9.35` | `stacksjs/stacks#3338`, `zig-utils/zig-waf#74` | `@stacksjs/waf` middleware and WAF-73 v1.0 qualification | Closed |
| `P10.16` | `stacksjs/guardian#37` | Guardian dashboard tests (149/149 when it closed), typecheck, lint, browser QA. Current results are the CI run on `main` | Closed |
| `P11.05` | `craft-native/craft#567` | Atomic `.part` downloads, scan hook, and `com.apple.quarantine` Gatekeeper verification | Closed |
| `P11.08` | `stacksjs/guardian#42` | Signed Developer ID `Guardian.app` (hardened runtime), live plain/zipped EICAR FSEvents quarantine, 16/16 Light/Dark UI verification | Closed |
| `P12.07`, `P12.08`, `P12.11`, `P12.13`, `P12.15` | `mail-os/mail#24`, `pantry-pm/pantry#364`, `stacksjs/attic#5`, `bughq/bughq#32`, `stacksjs/guardian#44` | Live mail and registry cutovers, Attic and bughq integrations, live EICAR rollout gate | All Closed |
| `P7.17`, `P11.09` | `zig-utils/zig-anti-virus#98`, `stacksjs/guardian#43` | macOS Endpoint Security blocking (`AUTH_EXEC`, `AUTH_OPEN`, modified `NOTIFY_CLOSE`) in a separately signed system extension | Closed. Entitlements granted; notarized Developer ID `Guardian.app` with the extension approved and Full Disk Access. Live: an executable carrying a test-only hash rule is denied at `AUTH_EXEC` (killed, verdict logged), a freshly built clean binary and `/bin/ls` run. 1-hour soak under normal developer load: one helper process throughout, no kernel client terminations, 11.8M `AUTH` events answered, 518 (0.004%) answered by the fail-open deadline fallback with time to spare and logged uncached, 0 placeholder skips. Fixes found live: zav `ced0e7e` (never open FIFOs, devices or placeholders in the handler), `4dc46aa` (close scans off the handler queue), `740dc86` (answer messages that arrive before `es_subscribe` returns), `ca0fe12` (cache non-file allows); Guardian `782c1b3` (per-build bundle version so `sysextd` replaces the extension). Follow-ups, closed: `zig-utils/zig-anti-virus#130` (close-scan drops under bursty writes, 0.15% of modified closes in a 1-hour soak), `#131` (excluded paths muted as targets) and `#132` (helper CPU). For `#132` the helper answers repeat opens from an in-memory verdict cache keyed on the message's own file stat and finds embedded archive headers with a vectorized search (zav `a8e2a92` through `195ad87`); a 1-hour soak of build 332 under the same developer load averaged 9.6% of one core (346 CPU-seconds), down from 96%, over 4.6M `AUTH` events with one helper process throughout, no kernel client terminations, 0 close-scan drops and 1,747 (0.04%) fail-open deadline answers. The EICAR test executable and a cached clean script rewritten in place with a test payload are still denied at `AUTH_EXEC` and `AUTH_OPEN` |

## 4. Release Candidates Ready for Maintainer Review

1. **`zig-utils/zig-anti-virus` `v0.5.5`** (latest; `v0.5.3` was the candidate first reviewed here):
   - GitHub Release with 18 assets plus `checksums.txt`: full `zav`/`zavd` builds, slim stripped `zav-scanner` multi-call builds and `libzav` C ABI + `zav.h` for each of `linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`, `windows-x64` and `freebsd-x64`.
   - `v0.5.4` added the slim scanner binaries, OS-gated host checks and pinned macOS 13.0 deployment targets; `v0.5.5` matched libclamav's PCRE match-limit semantics in `zavd` (coverage limits stay fail-closed), scaled the PCRE step budget with input size, and stopped embedding the literal EICAR string in binaries.
   - Since `v0.5.5` on `main`: idle worker trim (`02522b4`), the Endpoint Security helper (`30001d8` to `8cf0691`) and its live fixes and CPU work from `#130` to `#132` (through `195ad87`), for the next candidate.
   - Earlier fixes carried forward: stack-overflow fix (`#129`), 20x SIMD static TLS reduction, Zig 0.17.1 Linux `aarch64` `AT.HWCAP` compatibility, unverified `.cld` compilation fix, and `-Dbench` guard (`#128`).
2. **`zig-utils/zig-mime` `v0.1.2`:**
   - Released and pinned cleanly in both `zig-anti-virus` and `mail-os/mail` with zero `zig-bench` fetch in consumer builds.
3. **Guardian Web Dashboard, CLI (`guardian`), and Native macOS App (`Guardian.app`):**
   - The CI run on the release commit is the record of its checks: lint, typecheck (the app, its tests, `@guardian/core`, `@guardian/cli` and the STX views), the test suites, and the engine and macOS desktop suites. A candidate is ready only when that run is green.
   - Desktop bundle: `storage/framework/desktop/macos/Guardian.app` built via `bun scripts/build-desktop-app.ts`, signed with Developer ID Application (`TeamIdentifier=3JJRNQW6B7`, hardened runtime `flags=0x10000(runtime)`), verified via `codesign --verify --deep --strict --verbose=2`. It embeds the Endpoint Security system extension (`com.stacksjs.guardian.endpoint-security`) with its own provisioning profile; the app is notarized and stapled (`spctl`: `source=Notarized Developer ID`), and build 332 passed the live denial checks and the 1-hour soak in section 3.
   - Ready for maintainer review and explicit go/no-go approval before any public 1.0 release.
