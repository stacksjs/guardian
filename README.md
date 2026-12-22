# Guardian

Guardian is the operator surface for three engines that each stay standalone:

- [zig-anti-virus](https://github.com/zig-utils/zig-anti-virus) (`zav`): a low-memory malware scanner with a
  clamd-compatible daemon, host posture checks and CVE automation.
- [zig-waf](https://github.com/zig-utils/zig-waf): the web application firewall.
- `@stacksjs/malware`: the scanning integration in the Stacks framework.

Hosts run the `guardian` CLI and its daemon, which scan, quarantine and report to a Guardian
server. Operators work from that server's web dashboard, or from the native macOS app, which also
protects the Mac it runs on. Guardian is a [Stacks](https://stacksjs.com) application.

The program's plan is [docs/PLAN.md](docs/PLAN.md), and running a Guardian server is covered in
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## Getting started

```bash
./buddy dev
```

`./buddy doctor` checks your setup if anything does not start.

## Everyday commands

| Command | What it does |
|---|---|
| `./buddy dev` | Start the development servers |
| `./buddy migrate` | Apply pending database migrations |
| `./buddy test` | Run the test suite |
| `bun run typecheck` | Type check the app, its tests, the packages and the STX views, as CI does |
| `./buddy lint` | Lint, and `./buddy lint:fix` to fix what can be fixed |
| `./buddy upgrade` | Move to the latest Stacks release |
| `./buddy list` | Every other command |

## Where things live

- `app/`, `resources/`, `routes/`, `database/`: your application.
- `config/`: every setting, one typed file per subsystem. System dependencies
  are declared in `config/deps.ts`, and `deps.yaml` is generated from it.
- `storage/framework/defaults`: the framework's default models, actions, views
  and routes. It is a gitignored link to `node_modules/@stacksjs/defaults`, so
  it upgrades with the `stacks` dependency. Override any default by creating the
  same path under `app/` or `resources/`, or run `./buddy publish:defaults` to
  commit a copy of the whole tree instead.

## Feed distribution

Guardian signs and serves its rule pack and CVE index to enrolled hosts. Setup (the signing key,
the `GUARDIAN_FEED_*` and `NVD_API_KEY` variables, the zav binary), the endpoints, how hosts pin
the key, and why ClamAV databases are never served: [docs/FEEDS.md](docs/FEEDS.md).

## Program qualification

Measured `zavd` vs `clamd` memory and throughput benchmarks, live production mail and package
registry cutover verification, desktop Developer ID verification, and release candidate readiness:
[docs/QUALIFICATION.md](docs/QUALIFICATION.md).

Read more about Stacks at [stacksjs.com/docs](https://stacksjs.com/docs).
