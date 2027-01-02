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
before you open a pull request.

| Script                     | What it does                                                                                                       |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `npm run build`            | compiles to `dist/`                                                                                                |
| `npm run lint`             | ESLint and Prettier in check mode                                                                                  |
| `npm run typecheck`        | `tsc --noEmit`                                                                                                     |
| `npm test`                 | unit and property tests                                                                                            |
| `npm run test:integration` | integration tests against the compiled binary and, when `CHAPERONE_TEST_DATABASE_URL` names one, a real PostgreSQL |
| `npm run db:up`, `db:down` | starts and removes a PostgreSQL for development with Docker Compose                                                |
| `npm run test:e2e`         | end-to-end tests with the official MCP SDKs                                                                        |
| `npm run test:security`    | attack suite, against the PostgreSQL that `CHAPERONE_TEST_DATABASE_URL` names; writes `docs/security-report.md`    |
| `npm run test:perf`        | benchmarks against the compiled gateway; prints the table of [docs/performance.md](docs/performance.md)            |
| `npm run test:coverage`    | unit, property and integration tests with coverage gates                                                           |
| `npm run check`            | everything above except the attack suite and the benchmarks; must be green                                         |
| `npm run test:mutation`    | mutation tests of the policy evaluator, the operators, the path resolver and the approval rules; several minutes   |
| `npm run audit:licenses`   | checks the license of every package that is installed with the gateway, from `package-lock.json`                   |

## Continuous integration

Continuous integration runs the steps of `npm run check` on Linux and macOS with Node.js 24
and 26, against a PostgreSQL started for the job, and the attack suite in a workflow of its
own, with a PostgreSQL of its own. A third workflow plays the [demo](examples/demo/README.md)
with Docker Compose, as its README says to. The three run on every push and pull request.
Besides them:

| Workflow         | When                  | What it does                                                                                                                                          |
| ---------------- | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Dependency audit | every push, every day | fails on a published advisory of high or critical severity in any dependency (`npm audit`) and on a license that is not on the list; installs nothing |
| Benchmarks       | every week, on demand | runs `npm run test:perf` and publishes the numbers as an artifact; a missed target does not fail it                                                   |
| Mutation tests   | every week, on demand | runs `npm run test:mutation` and publishes the report as an artifact; fails below a score of 80                                                       |
| Windows          | every week, on demand | runs the unit and property tests on Windows, which is not a supported platform; its result fails nothing                                              |
| Release          | a tag `v*` is pushed  | checks the tagged commit, publishes the package to npm with provenance and creates the GitHub release; see [Releasing](#releasing)                    |

Every workflow pins the actions it uses to a commit, gives its token read access only, and
uses no secret; a test (`test/unit/ci/workflows.test.ts`) keeps it that way. The release
workflow is the one exception, and the test names it: the job that publishes may ask for a
provenance statement and its last step reads the npm token, and the job that creates the
GitHub release may write to the repository. Neither of the two runs a test.

## Releasing

A release is made by the maintainer, from `main`:

1. A pull request sets the version in `package.json`, `package-lock.json` and
   `src/version.ts`, and moves what is under `[Unreleased]` in `CHANGELOG.md` to a section
   `## [x.y.z] - date`, with the link definitions at the end of the file.
   `node scripts/release.ts vx.y.z` says whether the repository is ready for that tag.
2. Once it is merged, the tag `vx.y.z` is pushed on that commit of `main`.
3. The release workflow checks the tag against the versions and the changelog, runs
   everything `npm run check` runs and the attack suite, publishes the package to npm with
   `--provenance`, and creates the GitHub release with the changelog section as its notes.

The workflow needs one repository secret, `NPM_TOKEN`: an npm access token that may publish
`mcp-chaperone`. Nothing else in the repository reads it.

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

## Documentation

The documents say what the code does, and tests keep them to it
(`test/unit/docs`, and the tests of each command): the README's numbers and tables, the
examples of the policy reference, every setting of the configuration reference, every
command and option of the command reference, every link between documents. A change to
behavior changes the document in the same pull request.

- The README stays short. Reference material goes to `docs/`:
  [policy-reference.md](docs/policy-reference.md), [configuration.md](docs/configuration.md),
  [commands.md](docs/commands.md) and [tool-calls.md](docs/tool-calls.md).
- What does not hold goes to [docs/limitations.md](docs/limitations.md), in the same pull
  request that finds it.
- Never document a client, a version or a result that was not tested.
- An idea that is out of scope goes to [docs/roadmap.md](docs/roadmap.md), not into the code.
- `examples/policies/postgres-readonly.yaml` and `filesystem-sandbox.yaml` are copies of the
  reference policies in `test/security/policies`: change both or neither.

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org/), in English.
- The repository only accepts squash merges, so the pull request title becomes the commit on
  `main`. Write it as the final commit message.
- One logical change per pull request. Fill in the checklist in the pull request template.
- Never rewrite published history.

## Reporting security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
