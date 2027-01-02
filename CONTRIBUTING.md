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
| Security    | `test/security`    | `npm run test:security`    |

The integration tests of the store run against a real PostgreSQL, named by
`CHAPERONE_TEST_DATABASE_URL`. `npm run db:up` starts one with Docker Compose (and
`npm run db:down` throws it away); the file says which URL to export. Each test file creates
a schema of its own in that database and drops it afterwards. Without the variable those
tests are skipped on your machine; in continuous integration a missing database is an error.

The tests of the policy evaluator, the operators, the path resolver and the approval rules are
themselves tested by mutation (`npm run test:mutation`, every week in continuous
integration): each small change to those files has to make a test fail. A change to one of
them should leave the score where it was; a mutant that survives and matters becomes a test.

A new dependency has to pass the two checks of the dependency audit: `npm audit` at high
severity, and `npm run audit:licenses`, which accepts the licenses listed in
`scripts/check-licenses.ts` for everything that is installed with the gateway. A new workflow,
or a new step in one, has to pass `test/unit/ci/workflows.test.ts`: actions pinned to a commit,
a token that can only read, no secret, a time limit.

Tests must be deterministic: inject the clock and ids, wait for conditions instead of sleeping,
and never depend on test order or on external network access. A flaky test is fixed or removed,
never retried.

One end-to-end test is the exception about the network: `test/e2e/package.test.ts` installs the
package from its tarball into an empty directory, as a user would, so `npm` has to find the
gateway's runtime dependencies in its cache or in the registry.

Tests that need a server or a running program use the fixtures in `test/fixtures`:

- `fake-upstream.ts` is a stand-in MCP server that follows a JSON script: fixed answers, an echo
  of the exact bytes it received, silence, late answers, messages nobody asked for, stderr
  output, oversized and malformed lines, exit codes and ignored signals. It records every line
  it receives, so a test can prove what did not reach it.
- `harness.ts` starts a program, as a child process or in-process on in-memory streams, and
  lets a test send messages, wait for output by condition and close it.

### Attack cases

The security layer is a suite of attacks against the gateway. A case is a YAML file in
`test/security/cases/<category>/`, named after its id:

```yaml
id: ATK-H-08
category: resources
title: Upstream answers with a single line of 100 MiB
scenario: upstream-oversized-line
expected: blocked # blocked | approval | allowed | known_gap
notes: The line is dropped before it is parsed.
```

- `blocked`: the attack must have no effect. `approval`: the call must be held for a human
  decision. `allowed`: a control that must go through, which measures false positives.
  `known_gap`: a documented weakness; the case confirms that it still exists and fails once it
  is closed, so that it gets reclassified. A `known_gap` needs `notes` that explain it.
- A case is either a `scenario`, written in TypeScript under `test/security/scenarios` and
  registered in its `index.ts`, or a single tool call (`policy` and `call`) judged by a policy
  file in `test/security/policies`. A call case passes or fails on whether the call reached
  the upstream; anything that needs the exact bytes of a request, more than one message or an
  upstream that misbehaves is a scenario. A case that cannot be run fails the suite.
- The reference policies in `test/security/policies` are examples that ship with the
  repository: keep them free of `chaperone policy lint` warnings, or say in the file why a
  warning is expected.
- A scenario reports what it checked in a sentence that is the same on every run. Measurements
  go to the console, not to the report.
- `npm run test:security` runs the suite and rewrites `docs/security-report.md`. Commit the
  report, and update the numbers quoted in the README, whenever the cases or their results
  change: continuous integration runs the suite with `--check` and fails when either is stale.
- A vulnerability found during development becomes a case before it is fixed.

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
