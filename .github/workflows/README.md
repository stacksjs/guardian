# GitHub Actions

This folder contains the following GitHub Actions. Every action is pinned to a commit SHA.

- [CI][CI]: every check a change must pass
  - Lint: pickier, the copy and STX hygiene check, and the zig-waf OpenAPI contract and console parity checks
  - Typecheck: the app, its tests, the packages and the STX views
  - Test: the app's suite and the packages' suites, on Linux
  - Test on Postgres: the app's suite again, on the Postgres server pantry installs and starts
  - Engine Integration: builds `zav` and `libzav` from zig-anti-virus and runs the suites that call them, on Linux
  - macOS Desktop: the same engine build, then the desktop, FSEvents and Endpoint Security suites, on macOS
- [Release][Release]: on a `v*` tag, creates the GitHub release once a reviewer of the `release` environment approves it, and refuses to run while that environment has none. Guardian publishes no npm packages.
- [Labeler][Labeler]: labels pull requests from `.github/labeler.yml`
- [Deploy][Deploy]: deploys each green push to `main` with `buddy deploy`. A manual run deploys `main` only.
- [Preview][Preview]: deploys a pull request labelled `preview` to `pr-<number>.<preview domain>` with `buddy deploy:preview`, comments the URL, and removes it when the pull request closes or loses the label
- [Buddy Bot][BuddyBot]: opens dependency update pull requests with the locked `@buddysh/buddy`
- [Issue graph][IssueGraph]: keeps the `ready` and `blocked` labels in step with the issue graph
- [Linux kernel qualification][LinuxKernel]: collects Linux evidence for the engine

Required reviewers belong on the `production`, `preview` and `release` environments, in the repository's environment settings: each of those runs gets production credentials or publishes.

[CI]: ./ci.yml
[Release]: ./release.yml
[Labeler]: ./labeler.yml
[Deploy]: ./deploy.yml
[Preview]: ./preview.yml
[BuddyBot]: ./buddy-bot.yml
[IssueGraph]: ./issue-graph.yml
[LinuxKernel]: ./linux-kernel-qualification.yml
