# mcp-chaperone

[![CI](https://github.com/rodrigosuleiman/mcp-chaperone/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rodrigosuleiman/mcp-chaperone/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/rodrigosuleiman/mcp-chaperone/branch/main/graph/badge.svg)](https://codecov.io/gh/rodrigosuleiman/mcp-chaperone)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Security gateway for MCP tool calls: declarative allow/deny policy, human approval for risky
actions, and a tamper-evident audit trail. Sits between any MCP client and server.

> **Status: early development.** Nothing here is usable yet. The repository currently contains
> the project scaffold and quality gates; the gateway itself is being built in small, reviewed
> pull requests. Do not rely on it to protect anything.

## What it will do

For every `tools/call` request that passes through it, the gateway:

1. evaluates a declarative policy and decides to **allow**, **deny** or **require human
   approval**;
2. when approval is required, holds the call until another person approves or denies it;
3. records the decision and the outcome in an audit trail designed so that silent tampering is
   detectable.

Design principles:

- **External and deterministic.** The decision does not depend on the model or on the client.
- **Deny by default.** A call with no explicit rule does not go through.
- **Evaluate what is forwarded.** The server receives exactly what the policy evaluated.
- **Record before acting.** No call is forwarded before its decision is written down.
- **Honest about limits.** See below.

## What it is not

- Not a prompt firewall and not a prompt-injection classifier.
- Not an SQL or shell parser. Policy conditions are pattern matching over tool arguments.
- Not a defense against the local user. Over stdio, whoever controls the machine can remove the
  gateway from the client configuration. It guards against mistakes and manipulation of the
  **model**.
- Not a replacement for least privilege in the target system (for example, a read-only database
  role). It is defense in depth.

## Development

Requires Node.js 24 or newer.

```sh
npm ci
npm run check   # lint, typecheck, every test layer and the coverage gates
```

| Script                     | What it does                                             |
| -------------------------- | -------------------------------------------------------- |
| `npm run build`            | compiles to `dist/`                                      |
| `npm run lint`             | ESLint and Prettier in check mode                        |
| `npm run typecheck`        | `tsc --noEmit`                                           |
| `npm test`                 | unit and property tests                                  |
| `npm run test:integration` | integration tests against the compiled binary            |
| `npm run test:e2e`         | end-to-end tests                                         |
| `npm run test:coverage`    | unit, property and integration tests with coverage gates |
| `npm run check`            | everything above; must be green before a pull request    |

Continuous integration runs the same steps on Linux and macOS with Node.js 24 and 26.

Protocol facts the gateway relies on are recorded, with links to the specification, in
[docs/protocol-notes.md](docs/protocol-notes.md).

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute and [SECURITY.md](SECURITY.md) for
how to report a vulnerability.

## License

[Apache-2.0](LICENSE). Copyright 2026 Rodrigo Suleiman.
