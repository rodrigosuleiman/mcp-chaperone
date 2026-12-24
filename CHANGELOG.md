# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Project scaffold: strict TypeScript (ESM), ESLint, Prettier, Vitest with fast-check, and
  coverage gates that fail the build.
- Placeholder `chaperone` executable that only answers `--version` and `--help`.
- Contribution guide, security policy, ADR template and pull request template.
- Continuous integration on Linux and macOS with Node.js 24 and 26: lint, typecheck, unit,
  property, integration and end-to-end tests, and coverage gates.
- Protocol notes covering stdio framing, tool results, cancellation, progress, tasks, batches,
  version errors, SDK packages and timeouts for the `2025-11-25` and `2026-07-28` revisions.
- Framing layer: a bounded reader for newline-delimited JSON that drops oversized lines without
  buffering them, and a writer that keeps lines whole, ordered, LF-delimited and subject to
  backpressure, with a bounded queue of pending writes.
- JSON-RPC classification: requests, notifications, responses, batches and invalid messages;
  request id keys that keep the number `1` and the string `"1"` apart; and detection of
  disguised spellings of `tools/call`.
- Test fixtures: a scriptable fake MCP server and a harness that drives a program over stdio,
  as a child process or in-process.
- Upstream supervision: the MCP server is started directly from an argument vector (never
  through a shell) with an environment stripped of the gateway's own `CHAPERONE_` variables;
  its stdout is read with the bounded framing layer and backpressure, its stderr is relayed
  line by line with an `[upstream]` prefix and control characters escaped, and it is ended in
  stages (close stdin, `SIGTERM`, `SIGKILL`) so that it cannot outlive the gateway. On POSIX
  systems it runs in a process group of its own and the signals go to the whole group, so
  that a server launched through a wrapper such as `npx` is ended too.

- Transparent stdio proxy: messages are relayed between the client and the upstream as the
  original line, byte for byte and in order, with backpressure in both directions. Malformed
  input from the client is answered with standard JSON-RPC errors (`-32700`, `-32600`); batches,
  responses to requests that were never forwarded, requests that reuse a pending id,
  `tools/call` sent as a notification and disguised spellings of `tools/call` (`-32601`) never
  get through. Forwarded requests are tracked in a bounded table, and every `tools/call` still
  unanswered when the upstream exits is answered with `-32603` (`upstream exited`).
- ADR-0001: message-level proxy without the MCP SDK in the core.

### Fixed

- The executable exits quietly when its output pipe is closed instead of printing a stack trace.
