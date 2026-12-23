# Contributing

Thanks for your interest. This project is a security tool, so the bar for changes is
deliberately high: small pull requests, tests in the same change, and no shortcuts on the
quality gates.

## Setup

Node.js 24 or newer and npm.

```sh
npm ci
npm run check
```

`npm run check` runs lint, typecheck, every test layer and the coverage gates. It must be green
before you open a pull request. Continuous integration runs the same steps on Linux and
macOS with Node.js 24 and 26.

## Ground rules

- **Tests come with the code.** A pull request that adds behavior adds its tests. There are no
  follow-up "add tests" pull requests, no skipped tests and no lowered coverage thresholds.
- **A bug becomes a test first.** The fix includes the test that used to fail.
- **Fail closed.** When behavior is in doubt, deny the call, do not forward it, and record it.
  Never pick the permissive path for convenience.
- **Never echo untrusted input.** Error messages and generated responses use fixed text. Tool
  arguments, tool names and anything else controlled by the model or by the upstream server is
  treated as hostile data.
- **stdout belongs to the protocol.** Logs and diagnostics go to stderr.
- **Minimal dependencies.** Every runtime dependency needs an entry in
  [docs/dependencies.md](docs/dependencies.md) saying why it exists and what was considered
  instead. Development dependencies are pinned to exact versions.
- **No secrets.** No real tokens, database URLs or webhooks in code, tests, fixtures or examples.
- **Record decisions.** A non-trivial architecture decision gets an ADR in
  [docs/adr](docs/adr/README.md).
- **English everywhere:** code, comments, commits, documentation and user-facing text.

## Tests

| Layer       | Folder             | Run with                   |
| ----------- | ------------------ | -------------------------- |
| Unit        | `test/unit`        | `npm test`                 |
| Property    | `test/property`    | `npm test`                 |
| Integration | `test/integration` | `npm run test:integration` |
| End-to-end  | `test/e2e`         | `npm run test:e2e`         |

Tests must be deterministic: inject the clock and ids, wait for conditions instead of sleeping,
and never depend on test order or on external network access. A flaky test is fixed or removed,
never retried.

Tests that need a server or a running program use the fixtures in `test/fixtures`:

- `fake-upstream.ts` is a stand-in MCP server that follows a JSON script: fixed answers, an echo
  of the exact bytes it received, silence, late answers, messages nobody asked for, stderr
  output, oversized and malformed lines, exit codes and ignored signals. It records every line
  it receives, so a test can prove what did not reach it.
- `harness.ts` starts a program, as a child process or in-process on in-memory streams, and
  lets a test send messages, wait for output by condition and close it.

Property tests draw a fresh seed on every local run and print it on failure. Set
`FAST_CHECK_SEED` to an integer to replay a run; continuous integration pins it.

Coverage gates are enforced by `npm run check`: 90% of lines and 85% of branches globally, with
stricter per-folder gates for the security-critical modules (see `vitest.config.ts`).

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org/), in English.
- The repository only accepts squash merges, so the pull request title becomes the commit on
  `main`. Write it as the final commit message.
- One logical change per pull request. Fill in the checklist in the pull request template.
- Never rewrite published history.

## Reporting security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
