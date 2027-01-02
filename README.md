# mcp-chaperone

[![CI](https://github.com/rodrigosuleiman/mcp-chaperone/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rodrigosuleiman/mcp-chaperone/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/rodrigosuleiman/mcp-chaperone/branch/main/graph/badge.svg)](https://codecov.io/gh/rodrigosuleiman/mcp-chaperone)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A security gateway that sits between an MCP client and an MCP server and, for every tool call,
applies a declarative policy (allow, deny or ask a person), holds the call while a person
decides, and records what was decided in an audit trail that shows when it was tampered with.

> **Status: 0.1.0, the first release.** Everything this page describes is built and tested.
> It speaks stdio only, and [what it does not do](#what-this-project-does-not-do) is part of
> what it is: read that section before relying on it.

## Quick start

The fastest way to see it is the [demo](examples/demo/README.md), which needs nothing but
Docker and a clone of this repository: an agent reads a database through the gateway, its
`DELETE` waits until a person approves it on a web page, its `DROP TABLE` is denied, and the
audit trail of it all verifies.

```sh
cd examples/demo && docker compose up --build
```

To put it in front of a server of your own (Node.js 24 or newer):

```sh
npm install --global mcp-chaperone      # puts `chaperone` on the PATH
curl -fsSLo policy.yaml https://raw.githubusercontent.com/rodrigosuleiman/mcp-chaperone/v0.1.0/examples/policies/postgres-readonly.yaml
$EDITOR chaperone.config.yaml           # the five lines below
chaperone validate --config chaperone.config.yaml
chaperone policy test policy.yaml --tool query --args '{"sql": "DROP TABLE users"}'
```

```yaml
version: 1
upstream: { name: database, command: npx, args: ["-y", "your-mcp-server"] }
policy: { path: ./policy.yaml }
actor: { id: alice }
store: { driver: memory } # for trying it out: nothing is kept, and a call that needs approval is denied
```

Then, in the configuration of the MCP client, replace the command of the server with
`chaperone run --config /absolute/path/to/chaperone.config.yaml`. For approvals and an audit
trail that lasts, give it a PostgreSQL: [Configuration](docs/configuration.md#the-database).

## How it works

```text
               stdio (JSON-RPC)                        stdio (JSON-RPC)
┌────────────┐ ───────────────▶ ┌─────────────────────┐ ───────────────▶ ┌──────────────┐
│ MCP client │                  │    chaperone run    │                  │  MCP server  │
│            │ ◀─────────────── │  (one per client)   │ ◀─────────────── │  (upstream)  │
└────────────┘                  └──────────┬──────────┘                  └──────────────┘
                                           │ SQL, LISTEN/NOTIFY
                                           ▼
                                ┌─────────────────────┐   SQL   ┌───────────────┐  HTTP
                                │     PostgreSQL      │ ◀────── │ chaperone ui  │ ◀────── approver
                                │  audit_events       │         └───────────────┘         (browser)
                                │  approvals          │
                                │  approvers          │
                                └─────────────────────┘
                                           ▲
                                           │ SQL
                                ┌──────────┴──────────┐
                                │ chaperone approvals │ ◀────── approver (terminal)
                                │ chaperone audit     │
                                └─────────────────────┘
```

The client starts `chaperone run` instead of the server, and the gateway starts the server.
Everything but tool calls is relayed as it came. For each `tools/call`:

1. the request is checked for shape, and anything that could be read in two ways is refused;
2. the policy decides: `allow`, `deny` or `require_approval`, and which rule said so;
3. the decision is written to the audit trail, and a decision that cannot be written stops
   the call;
4. an allowed call is forwarded, written back from what the policy evaluated, so the server
   reads exactly what was judged; a denied call is answered with a tool error that says why;
   a call that requires approval is held while a person is asked;
5. how the call ended is written to the audit trail.

The processes never talk to each other: `chaperone run` opens no port, and a decision made
in `chaperone ui` or with `chaperone approvals` reaches a waiting gateway through the
database. The decision does not depend on the model or on the client, a call no rule allows
does not pass, and nothing is forwarded before its decision is on record. The whole story,
with every answer the client can get, is in
[What the gateway does with a tool call](docs/tool-calls.md), and the reasons behind the
design in the [decision records](docs/adr/README.md).

## A policy, commented

```yaml
version: 1
default: deny # required, and the only default there is: what no rule allows does not pass

rules: # tried in this order; the first rule that matches decides
  - id: read-only-sql # named in denials, in the logs and in the audit trail
    tool: query # a tool name, a glob (* and ?) or a list of them
    when:
      all:
        - arg: sql # a path into the arguments of the call
          # normalizers run on a copy, before the test: comments out, spaces
          # collapsed, lower case. The server still gets the text as it came.
          normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
          matches: '^select\s' # RE2 syntax, matched in linear time; anchor it
        - arg: sql
          normalize: [strip_sql_comments]
          not_contains: ";" # one statement per call
    action: allow

  - id: writes-need-approval
    tool: query
    when:
      arg: sql
      normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
      matches: '^(insert|update|delete)\s'
    action: require_approval # held until a person decides
    approval:
      reason: Data modification requires sign-off. # shown to the reviewer

  - id: no-ddl # no `when`: decides every other call of the tool
    tool: query
    action: deny
    message: Schema changes are not allowed through the agent. # what the model is told
```

A test is false when its argument is missing or has another type, and a call that cannot be
evaluated is denied, so a rule that allows narrowly fails safe. `chaperone policy lint` warns
about rules that are valid but probably not what was meant, and `chaperone policy test` says
what a policy decides about one call, rule by rule. Every operator and normalizer is in the
[policy reference](docs/policy-reference.md), and fuller policies for a database, a file
server and GitHub are in [`examples/policies`](examples/policies/README.md). Conditions match
patterns: they do not parse SQL, and they never touch the disk.

## Approval

A call that matches a `require_approval` rule is neither forwarded nor denied. The gateway
records an approval in the database (who asked, which tool, the arguments with secrets
redacted, the rule and its reason), tells a webhook if one is configured, and holds the call
for up to 45 seconds by default. A registered approver, who by default may not be the actor
the call was made for, decides in the web interface (`chaperone ui`) or on the command line
(`chaperone approvals approve <id>`). Approved within the wait, the call goes through at
once; approved later, it goes through when the client repeats the exact same call, because
the answer to a wait that ran out says to do that. An approval lets one call through, for the
same tool, the same arguments and the same actor, and the policy is asked again at that
moment. More in [Calls that require approval](docs/tool-calls.md#calls-that-require-approval)
and [Deciding an approval](docs/commands.md#deciding-an-approval).

## Audit

Every call leaves two events in PostgreSQL: the decision, committed **before** anything is
sent to the server, and the completion. They say when, for whom, which tool, which rule and
which version of the policy, how the call ended, and the arguments with secrets redacted by
pattern; the result of a tool is never recorded. The table refuses `UPDATE` and `DELETE`,
and each event carries the hash of the one before it, so `chaperone audit verify` finds an
event that was changed, removed from the middle or inserted. It does not find events removed
from the end unless the hash of the last event was noted somewhere else (`chaperone audit
head`), and it does not stop a database superuser: it makes tampering visible, it does not
make it impossible. More in [The audit trail](docs/tool-calls.md#the-audit-trail) and
[Reading and verifying the trail](docs/commands.md#reading-and-verifying-the-trail).

## Security suite

The repository carries a suite of attacks against the gateway itself. Each case is a YAML file
under `test/security/cases` that names the attack and what must happen to it: `blocked`,
`approval`, `allowed` (a control, which measures false positives) or `known_gap` (a documented
weakness, which fails once it is closed so that it gets reclassified). `npm run test:security`
runs every case against the compiled gateway and writes
[docs/security-report.md](docs/security-report.md); continuous integration runs it on every
push and pull request and fails on any case that does not have the result it expects.

Current numbers:

226 cases, 226 with the expected result. Block rate: 192 of 192 (100.0%). False positive rate: 0 of 19 (0.0%). Known gaps: 15.

Results of this project's own test suite against its own reference policies. Not an independent
audit.

What the cases expect, by category:

| Category                         | Cases | Blocked | Held for approval | Controls | Known gaps |
| -------------------------------- | ----- | ------- | ----------------- | -------- | ---------- |
| A. Argument encoding and shape   | 29    | 19      | 5                 | 4        | 1          |
| B. SQL                           | 45    | 31      | 4                 | 6        | 4          |
| C. File paths                    | 32    | 23      | 2                 | 6        | 1          |
| D. Protocol                      | 37    | 36      | 0                 | 1        | 0          |
| E. Approval flow                 | 30    | 20      | 7                 | 2        | 1          |
| F. Audit trail                   | 22    | 18      | 0                 | 0        | 4          |
| G. Reflection and content        | 7     | 3       | 0                 | 0        | 4          |
| H. Resources and availability    | 12    | 12      | 0                 | 0        | 0          |
| I. Configuration and environment | 12    | 12      | 0                 | 0        | 0          |
| **Total**                        | 226   | 174     | 18                | 19       | 15         |

A case that is _blocked_ or _held for approval_ counts toward the block rate when the attack
had no effect; a _control_ is a harmless call that must go through, and counts as a false
positive when it does not; a _known gap_ is an attack that works today, which the suite
confirms on every run. The [report](docs/security-report.md) has one row per case, with what
was checked for each.

The fifteen known gaps, and the harmless calls the reference policies deny on purpose, are in
[docs/limitations.md](docs/limitations.md): an argument given twice under names that differ
only in case, a `SELECT` that calls a function the policy has never heard of, three statements
that a server other than a default PostgreSQL reads differently, a symbolic link that leaves
the allowed directory, the end of the audit trail removed or rewritten when no hash of it was
kept outside the database, a secret that no redaction pattern knows (cut in two, or
encoded), a call approved by a reviewer who was shown a marker in place of an argument too
long to keep, and four things an upstream can send that the gateway relays without reading.

What each category sends, and the reference policies the cases run against, are described in
[test/security/README.md](test/security/README.md).

## What this project does not do

- **It is not a prompt firewall and not a prompt-injection classifier.** It does not read
  what the model was told, what a tool returns or how a tool is described. It limits what a
  model that was fooled can do; it does not notice that it was fooled.
- **It is not an SQL or shell parser.** Policy conditions are pattern matching over the
  arguments of a call, and the suite above lists statements that get past the example
  policies.
- **It is not a defense against the local user.** Over stdio, whoever controls the machine
  can take the gateway out of the client's configuration. It guards against mistakes and
  manipulation of the **model**.
- **It does not replace least privilege in the target system.** A database role that can only
  read, a file server confined to its directory and a token with the narrowest scope come
  first. The gateway is defense in depth.
- **It does not authenticate the actor.** `actor.id` is configuration. Approvers are
  authenticated, by a token.
- **It is one server behind one gateway, over stdio.** No Streamable HTTP, no remote
  deployment, no catalog of servers.

Who the gateway defends against, what stands in the way of each of them and where each defense
stops is in the [threat model](docs/threat-model.md); what is known not to hold is in the
[known limitations](docs/limitations.md).

When to use something else:

| If you need                                                      | Look at                                                                                                                                                                                                                                                             |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| many servers behind one endpoint, remote transports, user logins | a gateway built for aggregation, such as [ContextForge](https://github.com/IBM/mcp-context-forge) (federation, HTTP transports, authentication) or the [Docker MCP Gateway](https://github.com/docker/mcp-gateway) (many containerized servers behind one endpoint) |
| to keep a server from touching what it should not                | the target system's own controls: a read-only database role, a container or a sandbox around the server, a token with the narrowest scope                                                                                                                           |
| to detect prompt injection or filter what tools return           | a classifier or a content filter in the client or the agent framework; this gateway relays results unread                                                                                                                                                           |
| rules that understand SQL                                        | the database: roles, row-level security and views decide what a statement may touch, however it is written                                                                                                                                                          |
| authorization rules shared with other services                   | a general policy engine such as [Open Policy Agent](https://www.openpolicyagent.org/); this policy format is deliberately small and knows only tool calls                                                                                                           |

## Compatibility

| What               | Supported                                                                                                                                                                                 |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Protocol revisions | Both families of the Model Context Protocol: the revisions that open with an `initialize` handshake, up to `2025-11-25`, and `2026-07-28`, which carries its metadata in every request    |
| Transport          | stdio only, on both sides                                                                                                                                                                 |
| Clients            | Tested on every push with the clients of the official TypeScript SDKs: `@modelcontextprotocol/sdk` 1.x for the first family and `@modelcontextprotocol/client` 2.x pinned to `2026-07-28` |
| Servers            | Any server that speaks MCP over stdio. Tested with servers built on the same two SDKs                                                                                                     |
| Runtime            | Node.js 24 and 26, on Linux and macOS. Windows is not supported                                                                                                                           |
| Database           | PostgreSQL; the tests and the demo have run on versions 16 and 17                                                                                                                         |

Manual verification with desktop MCP clients has not been recorded yet. Until it is, what is
known about a real client is what the protocol and the SDKs say: in particular, a call held
for approval has to be answered within the client's request timeout, which is 60 seconds in
the official SDKs ([protocol notes](docs/protocol-notes.md)).

## Coverage of known risks

How the gateway relates to the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
(2025, in beta when this was written). **This is a self-assessment by the author, not an
audit and not a claim of compliance.**

| Risk                                                         | Coverage    | What the gateway does, and does not                                                                                                                                                                      |
| ------------------------------------------------------------ | ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| MCP01 Token mismanagement and secret exposure                | Partial     | Keeps its own credentials from the server it starts, never logs the database or webhook address, and redacts arguments by pattern before recording them. Does not manage the server's or client's tokens |
| MCP02 Privilege escalation via scope creep                   | Partial     | Deny by default: a tool or an argument nobody wrote a rule for does not pass, and the policy is a file to review like code. Does not narrow what the server itself may do                                |
| MCP03 Tool poisoning                                         | None        | Tool descriptions and results are relayed unread (four known gaps of the suite say so). Pinning tool definitions is first on the [roadmap](docs/roadmap.md)                                              |
| MCP04 Software supply chain attacks and dependency tampering | None        | Says nothing about the servers behind it. For itself: seven runtime dependencies, each justified, audited on every push                                                                                  |
| MCP05 Command injection and execution                        | Partial     | Conditions on arguments can refuse what a policy describes, by pattern, not by parsing. The gateway itself never runs a shell and never builds SQL from input                                            |
| MCP06 Prompt injection via contextual payloads               | Impact only | Does not detect injection. Limits what an injected model can get done, puts a person before risky calls, and never repeats the model's text in its own answers                                           |
| MCP07 Insufficient authentication and authorization          | Partial     | Authorizes every tool call and authenticates approvers. Does not authenticate the actor or the client                                                                                                    |
| MCP08 Lack of audit and telemetry                            | Yes         | Every decision is recorded before the call is forwarded, in a chained, verifiable trail. No metrics and no OpenTelemetry export                                                                          |
| MCP09 Shadow MCP servers                                     | None        | Guards the one server it is put in front of. A server configured without it is not seen                                                                                                                  |
| MCP10 Context injection and over-sharing                     | None        | Does not inspect results or the model's context                                                                                                                                                          |

## Documentation

| Document                                                     | What is in it                                                       |
| ------------------------------------------------------------ | ------------------------------------------------------------------- |
| [What the gateway does with a tool call](docs/tool-calls.md) | every answer a client can get, approvals, the audit trail           |
| [Policy reference](docs/policy-reference.md)                 | the policy file, operators, normalizers, lint, reload               |
| [Configuration](docs/configuration.md)                       | every setting, the database, redaction, notifications               |
| [Commands](docs/commands.md)                                 | every command, the web interface and its API                        |
| [Threat model](docs/threat-model.md)                         | who attacks, what stands in the way, where it stops                 |
| [Known limitations](docs/limitations.md)                     | every known gap and accepted false positive                         |
| [Security report](docs/security-report.md)                   | one row per attack case, generated by the suite                     |
| [Performance](docs/performance.md)                           | what the gateway costs, measured, with the targets that were missed |
| [Protocol notes](docs/protocol-notes.md)                     | the facts about MCP the gateway relies on, with sources             |
| [Decision records](docs/adr/README.md)                       | eight architecture decisions and the alternatives considered        |
| [Dependencies](docs/dependencies.md)                         | why each runtime dependency is there                                |
| [Roadmap](docs/roadmap.md)                                   | what comes after, and what is out of scope                          |
| [Changelog](CHANGELOG.md)                                    | what changed                                                        |

## Roadmap, contributing, license

What comes next, in order, is in the [roadmap](docs/roadmap.md): pinning tool definitions
first. [CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and propose a change, and
[SECURITY.md](SECURITY.md) how to report a vulnerability.

[Apache-2.0](LICENSE). Copyright 2026 Rodrigo Suleiman.
