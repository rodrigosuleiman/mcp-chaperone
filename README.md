# mcp-chaperone

[![CI](https://github.com/rodrigosuleiman/mcp-chaperone/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rodrigosuleiman/mcp-chaperone/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/rodrigosuleiman/mcp-chaperone/branch/main/graph/badge.svg)](https://codecov.io/gh/rodrigosuleiman/mcp-chaperone)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Security gateway for MCP tool calls: declarative allow/deny policy, human approval for risky
actions, and a tamper-evident audit trail. Sits between any MCP client and server.

> **Status: early development.** Do not rely on it to protect anything yet. What exists today is
> the stdio gateway (`chaperone run`), which applies the policy file to every `tools/call`
> request, forwards only what the policy allows, [records every decision](#the-audit-trail)
> before anything is forwarded, leaves the tools the policy denies outright out of `tools/list`
> and picks up changes to the policy file while it runs, the commands that check a policy
> and say what it decides about a call (`chaperone policy lint`, `chaperone policy test`), and
> the commands that [read, export and verify the audit trail](#reading-and-verifying-the-trail)
> (`chaperone audit`). A call that requires approval is
> [held while the gateway asks and waits](#calls-that-require-approval), and a
> [registered approver](#approvers) [decides it from the command line](#deciding-an-approval)
> (`chaperone approvals`) or on [a web page](#the-web-interface) (`chaperone ui`), and a
> webhook [can be told](#telling-approvers) that an approval was asked for.
> The gateway is being built in small, reviewed pull requests.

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

Who the gateway defends against, what stands in the way of each of them and where each defense
stops is in the [threat model](docs/threat-model.md); what is known not to hold is in the
[known limitations](docs/limitations.md).

## Demo

[`examples/demo`](examples/demo/README.md) plays the whole story with one command and
nothing installed but Docker: an agent reads a database through the gateway, its `DELETE`
waits until a person approves it on the web interface, its `DROP TABLE` is denied, and the
audit trail of it all verifies.

```sh
cd examples/demo
docker compose up --build
```

## Running the proxy

```sh
chaperone validate --config chaperone.config.yaml   # exit code 0, or 78 with the errors
chaperone run --config chaperone.config.yaml        # or: ... run -- npx -y some-mcp-server
```

`run` is what goes into the MCP client configuration in place of the server command. It speaks
the protocol on stdout and logs JSON lines on stderr. The configuration file can also be named
by the `CHAPERONE_CONFIG` environment variable; without one, nothing starts.

```yaml
version: 1

upstream:
  name: postgres # identifies the upstream in the logs
  command: npx # a command after `--` on the command line replaces command and args
  args: ["-y", "some-postgres-mcp-server"]
  env:
    DATABASE_URL: ${APP_DATABASE_URL} # variables for the upstream only

policy:
  path: ./policy.yaml # relative to this file
  watch: true # the default: read the file again when it changes

actor:
  id: ${CHAPERONE_ACTOR}

store:
  driver: memory # or postgres, with url: ${CHAPERONE_DATABASE_URL}
```

- `${VAR}` and `${VAR:-default}` are replaced from the environment. A variable that is not set
  and has no default is an error. Nothing is expanded twice and nothing is ever executed.
- Validation is strict: an unknown key is an error, reported with file, line and column. Error
  messages never repeat a value.
- `audit.redact_keys` and `audit.redact_values` take patterns in the same syntax as the
  policy's `matches` (RE2: no lookahead, lookbehind or backreference). They are compiled when
  the file is loaded, and one that cannot be used is an error like any other. They decide what
  the [audit trail](#the-audit-trail) keeps of a call's arguments.
- The upstream is started directly, never through a shell. It inherits the gateway's
  environment without the variables whose name starts with `CHAPERONE_`, so the gateway's own
  credentials do not reach it.
- Exit codes: `0` ok, `1` error, `64` wrong usage, `78` configuration or policy error. When the
  upstream exits by itself, `run` exits with the upstream's code.
- Shutting down never depends on the client. A client that stops reading the gateway's output
  holds the upstream back while the gateway is relaying, but once the gateway is shutting down
  or the upstream is gone, output the client leaves unread for `upstream.shutdown_grace_ms` is
  discarded and the gateway exits.

## The database

The audit trail and the approvals are kept in PostgreSQL, the only store that keeps anything
([ADR-0006](docs/adr/0006-postgresql-only-durable-store.md)). The gateway opens it and checks
its schema at startup, and writes the [audit trail](#the-audit-trail) and the
[approvals](#calls-that-require-approval) to it.

```yaml
store:
  driver: postgres
  url: ${CHAPERONE_DATABASE_URL} # postgres://user:password@host:5432/database
```

```sh
chaperone db status    # schema version, expected version; exit code 0 when they match, 1 otherwise
chaperone db migrate   # applies what is missing, each migration in a transaction of its own
```

- **Only `db migrate` changes the schema.** `chaperone run` never does: on a database that was
  not migrated, or that a newer version migrated, it logs what to do and exits with 78 before
  starting the server. On a database it cannot reach it exits with 1.
- Migrations are numbered SQL files, applied in order and only forward. Two `db migrate` at
  the same time do not conflict; one that fails is rolled back whole and is not recorded.
- The connection URL is never printed or logged, and neither is anything the database
  answers except its five-character error code. The variables whose name starts with
  `CHAPERONE_`, this URL among them, do not reach the server the gateway starts.
- Each process keeps at most five connections, plus one that listens for decisions while a
  call waits for approval, gives up connecting after 5 seconds and on a statement after 10,
  and refuses further operations while 1,000 are already waiting. A database that is down or
  slow makes operations fail; it does not make the gateway hang.
- Every value is sent to the database as a parameter. Nothing a client or a model supplies
  is ever made part of a statement.
- A string PostgreSQL cannot hold (one with a NUL character or half of a surrogate pair) is
  stored as `[ESCAPED]` followed by the string as JSON text, and read back as it was. Someone
  reading the tables with SQL sees that form in the rows that needed it.
- An audit event is at most 1 MiB of JSON; a larger one is refused, never cut.

With `store.driver: memory` there is no database: nothing survives the process, only the
10,000 most recent audit events are kept, and the `db`, `audit` and `approver` commands exit with 78. Every audit
event is written to stderr as one JSON line instead, whatever `logging.level` says. It is for
tests and for trying the gateway, not for running it.

## The audit trail

Every tool call leaves two events in the `audit_events` table, tied by a `call_id`:
`call_decision`, written **before** anything is sent to the server, and `call_completed`,
written when the call has ended.

```yaml
audit:
  on_failure: deny # or allow: forward a call even when its decision cannot be recorded
  max_arg_bytes: 8192 # the most the recorded arguments may take, as JSON
  redact_keys: ["ssn"] # added to the built-in key patterns
  redact_values: default # or off, or a list of patterns
```

- **Nothing is forwarded before its decision is committed.** The gateway waits for the
  database to confirm the `call_decision` event and only then writes the call to the server.
  A gateway that dies in between leaves a decision without its completion: evidence that the
  call may have run.
- **A decision that cannot be recorded stops the call.** When the database is down, slow or
  refuses the event, a call the policy allows is answered with
  `Blocked: the audit log is unavailable.` and nothing reaches the server. With
  `audit.on_failure: allow` the call is forwarded instead; the gateway warns about that
  setting every time it starts. A call the policy denies stays denied either way.
- **An event that did not get into the table is logged whole**, as an error on stderr, with
  the reason: that record is then the only place the event exists. A `call_completed` that
  cannot be recorded changes nothing for the client, who already has the answer.
- **What an event holds.** When, which gateway process, the configured `actor.id`, the
  operating system user, the upstream's name, the request id with its type (`n:7` for the
  number 7, `s:7` for the string), the tool, the decision (`allow`, `deny`, or `error` when
  an allowed call was stopped by the audit itself), the rule and the hash of the policy that
  decided, and for the completion how the call ended (`forwarded_ok`, `forwarded_tool_error`,
  `forwarded_rpc_error`, `not_forwarded`, `upstream_unavailable`), how long it took and the
  size of the answer in bytes. A forwarded call the client cancelled has no outcome and says
  `cancelled` in its detail: whether the server ran it is not known.
- **The client's name, its version and the protocol version are whatever the client said.**
  They describe it; they do not identify it. The trace id is taken from a well-formed
  `traceparent` in the request's `_meta`.
- **Arguments are recorded redacted.** A value under a key that looks like a secret
  (`password`, `token`, `api_key`, `authorization`, `cookie`...) becomes `"[REDACTED]"`, and
  so does each part of a string that looks like one (a JSON Web Token, `Bearer ...`, an AWS
  access key id, a PEM private key, a password in a URL). What is left is cut to
  `audit.max_arg_bytes`. Redaction is by pattern: a secret under an ordinary key and of no
  known form is recorded as it is. The server always receives the arguments as they came.
- **The fingerprint** (`args_fingerprint`) is the SHA-256 of the upstream's name, the tool and
  the arguments as they were evaluated, not as they were redacted: two calls have the same
  one exactly when they ask for the same thing. A secret with few possible values could in
  principle be recovered from it by trying them all.
- **The result of a tool is never recorded**, only its size and whether it reported an error.
- **Calls the gateway refuses to carry are recorded too**, as denied under the rule id
  `__malformed__`, with the reason in the event's detail: a `tools/call` that is not shaped
  like one or reuses an id, one sent as a notification, a method that is a disguised
  spelling of `tools/call`, and a message that
  [could be read in two ways](#messages-that-could-be-read-in-two-ways) and names
  `tools/call` to one of its readers or repeats a key. Such events have no arguments and no
  fingerprint.
- **The gateway itself is on record**: `gateway_start` and `gateway_stop` (with how it ended
  and its exit code), and `policy_reload` for every change of the policy file, accepted (with
  the hash it replaced) or rejected (with what was wrong; the hash is the one that stays in
  force). With `audit.on_failure: deny`, a gateway that cannot record its own start does not
  start.
- Events of one gateway are written one at a time, in the order things happened, and each is
  chained to the one before it by a hash. Recording takes five round trips to the database
  per event, and **while a decision is being recorded the gateway reads nothing further from
  the client**: a slow database slows every message down, and one that is down delays each
  call by up to the connection time limit before it is denied.
- An event is at most 1 MiB. With `audit.max_arg_bytes` raised near that, or a tool name of
  that size allowed, events stop fitting, and a call whose event does not fit is treated like
  any other that cannot be recorded.
- **The table is insert-only.** A trigger refuses every `UPDATE`, `DELETE` and `TRUNCATE` on
  `audit_events`, whether or not the statement matches a row. It stops mistakes and anything
  done through an ordinary role. It does not stop the owner of the table or a database
  superuser, who can disable it.
- **The chain is what makes a change visible**
  ([ADR-0004](docs/adr/0004-write-ahead-audit-with-hash-chain.md)). Each event's `hash` is
  the SHA-256 of the previous event's hash and of the event itself, and appends from every
  gateway process are serialized, so the trail is one chain. Reading it in order finds the
  first event that was changed, removed from the middle or the beginning, inserted or moved.
  It does **not** find events removed from the end, or a trail rewritten from some event on
  with every later hash computed again: both leave a chain that fits, and only a hash of the
  trail's last event noted outside the database gives them away. An event's position (`seq`)
  is not part of its hash, and positions may skip numbers.
- `audit.hash_chain: false` has no effect: events are always chained.

### Reading and verifying the trail

```sh
chaperone audit tail -n 20            # the last 20 events, oldest first, one line each
chaperone audit tail --follow --json  # every new event as it is recorded, one JSON object per line
chaperone audit export --format jsonl --since 2026-12-01 --out december.jsonl
chaperone audit export --format csv   # with a header; to stdout without --out
chaperone audit head                  # position and hash of the last event
chaperone audit verify --expect-head <hash>
```

The four commands read the database named by `store.url`, change nothing in it, and need the
schema this version works with: on any other they exit with 78 and say to run
`chaperone db migrate`. On a database they cannot reach they exit with 1.

- **`audit tail`** prints the most recent events (10 without `-n`, at most 10,000): position,
  time, type, then the fields that have a value. Tool names, client names and the like are
  chosen by a client or a model, so a value that is not plain letters, digits and `_ . : / @ -`
  is printed in double quotes with JSON escapes, control characters and direction marks
  included, and cut after 64 characters: a recorded value cannot forge a field, a line or a
  terminal command. `--json` prints each event whole. `--follow` keeps running, looks for new
  events once a second, and exits with 0 on `SIGINT`, `SIGTERM` or `SIGHUP`.
- **`audit export`** writes every event in the order they were recorded. `--since` keeps the
  events recorded at or after a time and `--until` those before it; a time is a date
  (`2026-12-01`, midnight UTC) or a date and time with its zone (`2026-12-01T08:30:00-03:00`).
  The filter goes by the time each gateway gave its events, which need not grow with their
  position. `--out` creates the file, readable by its owner only, and never replaces one that
  exists; if the export cannot be completed, the file is removed and the exit code is 1.
  - `jsonl`: one JSON object per line, with the column names of the table, `seq` first and
    `prev_hash` and `hash` last. A line break, a control character or a Unicode line separator
    inside a value is written as an escape, so one line is always one event.
  - `csv`: a header and one row per event, quoted as RFC 4180 describes, with lines ending in
    a line feed. The arguments and the detail are JSON text in one cell. **A cell that begins
    with `=`, `+`, `-`, `@`, a tab or a carriage return gets an apostrophe in front**, so that
    a spreadsheet does not run what a model put in an argument as a formula. A column without
    a value is an empty cell; an empty string is `""`. Other control characters are written as
    they were recorded: open a CSV export in a spreadsheet, not on a terminal.
- **`audit verify`** reads the whole trail and checks the chain. Exit code 0 when every event
  fits; 1 when one does not, with the position of the first such event and what is wrong with
  it (`hash_mismatch`: the event was changed; `broken_link`: an event was removed, inserted or
  moved just before it; `out_of_order`; `head_mismatch`), and never anything of an event's
  content; and 1 when the trail could not be read to its end, which is reported as "NOT
  verified", never as intact.
- **`audit head`** prints the `seq` and the `hash` of the last event. Events removed from the
  end of the trail leave a chain that fits, so `audit verify` alone cannot see them: note the
  hash somewhere outside the database (a ticket, another system's log) and give it to
  `audit verify --expect-head` later. The trail must then **end** at that hash, so verify
  against the head noted last: events recorded after it was noted are a `head_mismatch` too.

## Approvers

An approver is a person who may decide the calls a policy holds back for approval. The gateway
[asks and waits](#calls-that-require-approval), and an approver
[answers with `chaperone approvals`](#deciding-an-approval), using the token these commands
hand out.

```sh
chaperone approver add maria      # registers her and prints her token, once
chaperone approver list           # name, active or disabled, and since when; one line each
chaperone approver disable maria  # her token is the token of nobody from then on
```

```text
approver: maria
token: 3q2-7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
This token is shown this once and cannot be shown again: only its SHA-256 hash is kept.
Hand it to the approver over a channel you trust. Whoever holds it decides as this approver.
```

- **The token is 32 random bytes** from the operating system, printed as 43 characters. The
  database is given its SHA-256 and nothing else, so the token cannot be read back from the
  database, from a backup or by any command: a lost token is replaced by disabling the
  approver and registering another.
- **The token is the approver.** There is no password and no second factor next to it. It is
  printed on stdout: mind the terminal's scrollback and anything that records the session.
- **A token nobody could read is taken back.** If the output cannot be written
  (a pipe whose reader has gone away, say), the approver is disabled again and the command
  exits with 1, because nobody is known to hold that token. The name is spent all the same.
- **A name is 1 to 64 characters from `a-z`, `0-9` and `-`**, and it is what a policy lists
  under `approval.approvers`. It cannot begin with a hyphen on the command line, which would
  read it as an option. A name that is taken is refused with exit code 1, and a name is never
  given to a second token, not even after its approver was disabled: what the audit trail
  says `maria` decided was always decided with the same token.
- **Disabling is for good.** An approver is never removed and never enabled again. Disabling
  one that is already disabled changes nothing and exits with 0; a name nobody has exits
  with 1.
- **`approver list` never prints a token hash**: it is of no use to a person, and it is what a
  guess at a token would be checked against.
- At most 1,000 approvers are kept, disabled ones included.
- Like the `audit` commands, these exit with 78 on a schema that is not the one this version
  works with and with the memory store, with 1 when the database cannot be used, and never
  print the connection URL.
- Registering and disabling approvers is not recorded in the audit trail. Whoever can run
  these commands with the database's credentials can make an approver; keep the credentials
  with the people who may.

## What happens to a tool call

Every `tools/call` request from the client is decided by the policy file before anything is
sent to the server. Everything else is relayed as the line that was received, unless the line
[could be read in two ways](#messages-that-could-be-read-in-two-ways).

| The call                                            | What the client gets                                            | Reaches the server |
| --------------------------------------------------- | --------------------------------------------------------------- | ------------------ |
| is allowed by a rule                                | the server's answer, byte for byte                              | yes                |
| is denied by a rule                                 | `Blocked by policy (rule: <id>).` and the rule's `message`      | no                 |
| matches no rule                                     | `Blocked by policy: no rule allows this tool call.`             | no                 |
| cannot be evaluated                                 | `Blocked by policy: the call could not be evaluated safely.`    | no                 |
| requires approval                                   | see [Calls that require approval](#calls-that-require-approval) | when approved      |
| is allowed, and the decision cannot be recorded     | `Blocked: the audit log is unavailable.`                        | no                 |
| is not shaped like a tool call                      | JSON-RPC error `-32602`                                         | no                 |
| is a notification, or spells the method differently | nothing, or JSON-RPC error `-32601`                             | no                 |

- **A denial is a tool result, not a protocol error**, so that the model reads why:
  `{"content":[{"type":"text","text":"..."}],"isError":true}`, with `"resultType":"complete"`
  when the request is from the `2026-07-28` revision of the protocol.
- **A denial never repeats what the request said.** Its text is fixed wording plus the id and
  the `message` of the rule, which come from the policy file. The tool name and the arguments
  are chosen by the model and could carry instructions for it, or for whoever reads the answer.
- **The server receives what was evaluated.** An allowed call is not forwarded as the line the
  client sent. The gateway writes the request back from what it parsed and evaluates the policy
  on that text, so both read the same thing. In
  `{"sql":"drop table users","sql":"select 1"}` the policy sees `select 1`, and so does the
  server: the first value is gone. The other way round, the policy sees the `drop` and denies
  the call. The same goes for unusual escapes and for a repeated `name` or `params`. See
  [ADR-0003](docs/adr/0003-forward-what-was-evaluated.md).
- `params` must be an object, `params.name` a non-empty string of at most
  `limits.max_tool_name_length` UTF-16 code units (default 256), and `params.arguments` an
  object, `null` or absent. Absent and `null` arguments are evaluated as `{}` and forwarded as
  they came. Other members of `params`, such as `_meta`, are forwarded too.
- A call is refused with `-32602` when its `params` has a member that reads like `name` or
  `arguments` without being it: another case (`Name`), full-width letters or invisible
  characters. Such a member would be forwarded next to the real one, and a server whose JSON
  parser matches names without regard to case, as Go's `encoding/json` does, could read it
  instead of the one the policy evaluated.
- A tool that `tools/list` never showed, or that the gateway hid from it, is evaluated like
  any other.
- Each decision is logged on stderr with the rule that made it and the hash of the policy
  file, never with the tool name or the arguments.

Limits to know about:

- **Numbers are read as JavaScript numbers.** An integer beyond 2^53 loses precision and a
  number too large for a double becomes `null` when the request is written back. The policy
  and the server still see the same value, but it may not be the value the client sent.
- An allowed call that, written back, is longer than `limits.max_message_bytes` is denied
  (`1e20` is four bytes on the way in and twenty-one on the way out).
- **Names inside `arguments` belong to the tool.** The policy evaluates the argument it
  names. When a call also carries the same name in another case (`sql` and `SQL`), both are
  forwarded, and a server whose JSON parser matches names without regard to case, as Go's
  `encoding/json` does, may read the one the policy did not evaluate. A policy for such a
  server has to deny the other spellings by name.

### Messages that could be read in two ways

What a message is, the gateway decides from the last value of each exact key, as its JSON
parser does. A server may read the same line differently: some parsers keep the first value
of a key that is written twice, and some match member names without regard to case. A line
the gateway relayed as a harmless method could then be a `tools/call` to the server. So a
message from the client is never relayed, whatever its method, when at its top level:

- `jsonrpc`, `id` or `method` is written more than once
  (`{"method":"tools/call","method":"ping",...}`), or
- a member reads like `jsonrpc`, `id`, `method` or `params` without being it: another case
  (`Method`), full-width letters or invisible characters.

A request written like that is answered with JSON-RPC error `-32600` (with `id: null` when a
key is repeated, since the id itself may be the repeated key); a notification or a response
is dropped. Both are logged. A repeated `params`, and anything below the top level of a
message that is not a tool call, is left alone.

## Calls that require approval

A call that matches a `require_approval` rule is neither forwarded nor denied on the spot. The
gateway asks a human and holds the call:

1. It looks for an approval of the same call that somebody gave already, and for one that
   somebody is being asked for ([below](#the-same-call-again)). When there is neither, it
   records an **approval** in the database, as pending: on whose behalf the call is made
   (`actor.id`), the server, the tool, the arguments as they are
   [redacted for the audit trail](#the-audit-trail), the rule with its `reason`, who may decide
   (the rule's `approvers`), and the fingerprint of the call, a SHA-256 over the server, the
   tool and the arguments exactly as they were evaluated. The arguments themselves are not
   kept. The audit trail gets an `approval_requested` event.
2. It waits for the decision: until the `wait_seconds` of the rule, or else
   `approval.wait_seconds` (45 by default), have passed since the call arrived, and never past
   the time the approval expires
   (`approval.ttl_seconds` after it was asked for, 900 by default). Keep the wait below the
   request timeout of the client, which is 60 seconds in the official SDKs
   ([protocol notes](docs/protocol-notes.md#9-default-request-timeouts)), or the client gives up
   before the gateway answers.
3. It does what the decision says:

| What happened                                             | What the client gets                                                                                                                                            | Reaches the server |
| --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| approved, within the wait or before the call was repeated | the server's answer, byte for byte                                                                                                                              | yes                |
| approved, and the policy in force by then denies the call | the denial of that policy                                                                                                                                       | no                 |
| denied by an approver                                     | `A human reviewer denied this action (approval: <id>).`                                                                                                         | no                 |
| nobody decided within the wait                            | `This action requires human approval and is still pending (approval: <id>). Do not change the arguments. Retry the exact same call after it has been approved.` | no                 |
| the approval expired, or was cancelled by somebody else   | `The approval request for this action ended without a decision (approval: <id>). Retry the exact same call to ask again.`                                       | no                 |
| the actor already has `approval.max_pending` (50) pending | `Too many actions are already waiting for approval. Try again later.`                                                                                           | no                 |
| the approval cannot be kept or read                       | `Blocked: this action requires human approval and the approval store is unavailable.`                                                                           | no                 |
| the client cancels the call (`notifications/cancelled`)   | nothing: a cancelled request is not answered                                                                                                                    | no                 |

- **Waiting holds nothing else back.** Other calls and every other message are relayed while a
  call waits, in both directions, and any number of calls can wait at once. The id of a waiting
  request stays taken: a second request with it is refused, and nothing the server says can
  answer it.
- **What is approved is what is forwarded.** The line that goes to the server after an approval
  is the request as it was evaluated when it arrived. The answers above carry fixed wording and
  the id of the approval, which the gateway made up; they never repeat the tool name or the
  arguments.
- **The policy is asked again at the moment of the approval.** If the policy file changed in
  between and now denies the call, the call is denied although somebody approved it. If it now
  allows the call, or still asks for approval, the call goes through.
- **A grant is used once.** The approval becomes `consumed` in one conditional statement
  before the call is forwarded, with the id of the gateway process that used it, and the audit
  trail gets a second `call_decision` event, `approval_granted`, before anything is sent. A
  grant that cannot be recorded stops the call (`Blocked: the audit log is unavailable.`),
  unless `audit.on_failure` is `allow`.
- **A cancellation ends the wait.** The approval is cancelled, which is final: nobody can
  approve it afterwards. Nothing is sent to the server, not even the cancellation, because the
  server never saw the call. The same happens to every waiting call when the client closes its
  end or the gateway is stopped. An approval that other calls share is cancelled with the last
  of them ([below](#the-same-call-again)).
- **Progress.** While a call waits, a client that sent a `progressToken` with it gets a
  `notifications/progress` every 10 seconds, counting up from 1, with the message
  `Waiting for human approval.`. None is sent without a token, or once the call was answered or
  cancelled. Whether progress extends the client's timeout is up to the client.
- **How the call ended is in the audit trail**: its `call_completed` event says
  `approval_granted`, `approval_denied`, `approval_pending`, `approval_expired` or
  `approval_cancelled`, with the id of the approval.
- **A database that goes away during the wait** does not end the wait at once: a database that
  comes back within it is found again. When the wait is over and the approval cannot be read,
  the call is denied.
- `approval.ttl_seconds` and `approval.grant_ttl_seconds` (how long an approved call may still
  be forwarded, 300 by default) are at most 31,622,400 seconds (366 days).
- With `store.driver: memory` there is nowhere to keep an approval: the call is denied at once
  with the text `approvals require the postgres store`.
- Why the gateway waits and then defers, instead of holding the request for as long as it
  takes or using the protocol's own ways of asking for input, is in
  [ADR-0005](docs/adr/0005-wait-then-defer-approval.md).

### The same call again

Two calls are the same call when they have the same fingerprint and the same actor: the same
server, the same tool and the same arguments, on behalf of the same `actor.id`. The order of
the keys in the arguments does not matter. Anything else does: another value, one more or one
less key, a space more in a string, another tool, another actor.

- **A call that was approved after its wait ran out goes through when it is repeated.** The
  approval stays `approved` for `approval.grant_ttl_seconds` after the decision (the grant).
  The same call, arriving within that time, uses the grant and is forwarded without anybody
  being asked again. This is what the answer `still pending ... Retry the exact same call
after it has been approved` is for. What is forwarded is the repeated call as it was
  evaluated when it arrived, under the policy in force then: a policy that denies it by then
  denies it, and the grant is left to run out.
- **A grant lets one call through.** Using it is the one conditional statement described
  above: of any number of identical calls that arrive together, from one gateway process or
  from several, exactly one is forwarded. The others ask like a call nobody approved. A third
  identical call, after the grant was used, asks again; so does one that arrives after the
  grant ran out.
- **Identical calls share one pending approval.** A call whose approval is still pending is
  not asked about twice: the second call waits for the approval of the first, for its own
  wait. Finding the pending approval or creating one is a single step in the database, taken
  in turn by the calls of one actor, so identical calls from several gateway processes share
  one approval too, and `approval.max_pending` cannot be passed by asking at the same time. A
  call that joins an approval adds no `approval_requested` event; its `call_decision` and
  `call_completed` events carry the fingerprint and, at the end, the id of the approval.
- **When the shared approval is approved, one call goes on and the others ask again.** The
  ones that did not get the grant create a new approval (with an `approval_requested` event of
  their own) and wait for it for what is left of their wait. A call does this at most 8 times.
- **A cancelled call takes the approval with it only when no identical call is waiting.** The
  gateway cancels an approval it asked for when the last of its calls that wait for it is
  cancelled. It leaves alone an approval that another gateway process asked for.

### Telling approvers

Without anything else, approvers look for pending approvals with
`chaperone approvals list --status pending` or on the first page of
[the web interface](#the-web-interface), which reloads itself. With a webhook in the
configuration, the gateway also tells it about every approval it creates:

```yaml
approval:
  notify:
    webhook_url: ${CHAPERONE_WEBHOOK_URL} # where to post; without it nobody is told
    format: slack # the default; or json
    ui_base_url: http://127.0.0.1:8787 # the default: where approvers open the web interface
    include_args: false # the default: the arguments of the call are not sent
    timeout_ms: 3000 # the default: how long the webhook has to answer
```

- **One `POST` per approval, when it is created.** A call that joins an approval that was
  pending already, or that uses a grant, tells nobody again. The approval and its
  `approval_requested` event are on record before the request is made.
- **Nothing waits for the webhook.** The call is held, answered or forwarded exactly as it
  would be without one. A webhook that is slow, answers with an error, refuses the
  connection or is gone is a warning in the log (`approval notification not delivered`, with
  the id of the approval and `timeout`, `status`, `network` or `busy` as the reason), and
  the approval is pending all the same. There is no second try.
- **`format: slack`** posts `{"text": "..."}`, for a Slack incoming webhook:

  ```text
  Approval needed: `<tool>` on `<upstream>` requested by `<actor>` (rule `<rule id>`). <ui_base_url>/approvals/<id>
  ```

  The name of the tool is chosen by the model, so every value is written as code, where
  nothing formats the text: `&`, `<` and `>` are sent as entities (a name like `<!channel>`
  mentions nobody and `<https://...|text>` is not a link), a backtick is sent as `\u0060`
  and a backslash as `\\`, and line breaks, characters that cannot be seen or that change
  the direction of text and every space but a single plain one are sent as `\uXXXX`
  escapes. A value longer than 256 characters is cut, and the text says by how much.

- **`format: json`** posts the fields for a program to read: `id`, `actor`, `upstream`,
  `tool`, `rule_id`, `reason` (`null` when the rule gives none), `expires_at` (ISO 8601, UTC)
  and `url`. They are the values as they are kept, with nothing escaped: whoever shows them
  to people has to treat the tool name as text a model wrote.
- **The arguments are not sent** unless `include_args` is `true`, and then only as they were
  redacted to be kept, never as the client sent them: `args` and `args_truncated` in the
  `json` format, a code block after the line of text in the `slack` format (at most 3,000
  characters of it, with a line that says how much was left out).
- **The link** is `ui_base_url`, without the slashes it ends in, then `/approvals/` and the
  id of the approval: the page of that approval in the web interface. The same setting is
  the name [the web interface answers to](#the-web-interface).
- **The addresses are checked when the configuration is loaded.** `webhook_url` must be an
  `http` or `https` address, and `ui_base_url` one without a query or a fragment; anything
  else is a configuration error (exit code 78). The address of the webhook usually holds a
  credential: it is never logged, and neither is what the webhook or the network answered.
- **A redirection is not followed**, so the notification goes to the configured address or
  nowhere, and the answer of the webhook is not read beyond its status (`200` to `299` is
  delivered). At most 100 notifications are on their way at once; one more is not sent.
- **When the gateway stops**, notifications still on their way get up to three seconds, or
  their own time limit if that is shorter.
- With `store.driver: memory` no approval is ever created, and nobody is told anything.

## Deciding an approval

```sh
chaperone approvals list --status pending   # what waits for a decision, newest first
chaperone approvals show <id>               # one approval, with the arguments as they are kept
read -rs CHAPERONE_APPROVER_TOKEN && export CHAPERONE_APPROVER_TOKEN   # paste the token
chaperone approvals approve <id> --note "ticket 42"
chaperone approvals deny <id> --note "not on a Friday"
```

```text
approval: 00000000-0000-4000-8000-000000000001
status: pending
created: 2027-01-15T07:59:00.001Z
expires: 2027-01-15T08:14:00.001Z
actor: alice
upstream: demo
tool: query
rule: writes-need-approval
reason: "Data modification requires sign-off."
may decide: maria, joao
fingerprint: ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
policy: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
arguments (secrets redacted):
  {
    "options": {
      "password": "[REDACTED]"
    },
    "sql": "delete from t"
  }
```

The four commands work on the database named by `store.url`, the one the gateways record
into. They run anywhere that database can be reached from; they do not talk to a gateway.

- **`approvals approve` and `approvals deny` take the approver's token from the environment
  variable `CHAPERONE_APPROVER_TOKEN`, and from nowhere else.** There is no option and no
  argument for it, because the list of processes would show it: a token on the command line
  is a usage error (exit code 64), with or without one in the environment. Without the
  variable the commands exit with 64 and say that `CHAPERONE_APPROVER_TOKEN is not set`. A
  value that is `not the token of an approver who may decide` is refused with exit code 1, in
  the same words whether it is not a token at all, a token nobody was given, or the token of
  an approver who was disabled. Nothing is trimmed: a space or a line break around the token
  makes it another value. The token is never printed, logged or recorded.
- **A decision is recorded once.** It is one conditional statement on an approval that is
  still pending at that moment: of two decisions about one approval, the first stands and the
  second is told that the approval `can no longer be decided`, with the status it has
  (`approved`, `denied`, `expired`, `cancelled` or `consumed`). So is a decision that comes
  after the approval expired.
- **Who may decide.** When the rule lists `approvers`, only they may approve or deny. An
  approver whose name is the `actor.id` the call was made for may deny it and may not approve
  it, unless `approval.forbid_self_approval` is `false` in the configuration the command
  reads. Names are compared character for character. A decision that is not allowed changes
  nothing and exits with 1.
- **What an approval does.** The call it covers is forwarded once: at once if it is still
  [waiting](#calls-that-require-approval), otherwise when the client
  [repeats the same call](#the-same-call-again) within `approval.grant_ttl_seconds` (300 by
  default) of the decision. The command reads that time from its own configuration file, so
  give approvers the configuration the gateways use. A denial answers a waiting call with
  `A human reviewer denied this action`; a call repeated after a denial asks again.
- **`--note`** keeps up to 1,000 characters with the decision. It is shown by
  `approvals show` and recorded in the audit trail.
- **Every decision is an `approval_decision` event** in the [audit trail](#the-audit-trail):
  the approval's id, who decided (`decided_by`), `approval_granted` or `approval_denied`, the
  note, the actor, the tool, the redacted arguments and the fingerprint of the call, and the
  operating system user who ran the command. The exit code is 0 only when the decision and
  its event were both recorded. The decision is recorded first; if the event then cannot be
  written, the decision stands (a gateway may have acted on it already), the command exits
  with 1, says so, and prints the event on stderr so that it can be kept somewhere else. The
  approval itself still says who decided, when and with which note.
- **`approvals list`** prints the 1,000 most recently created approvals, newest first, one
  line each: id, status, when it was created, actor, server, tool and rule, then when it
  expires (pending), who decided, and until when the grant lasts (approved). `--status` keeps
  one of `pending`, `approved`, `denied`, `expired`, `cancelled`, `consumed`. `--json` prints
  one JSON object per line with every column of the table.
- **`approvals show`** prints one approval, one field per line, and the arguments last, as
  they are kept: [redacted](#the-audit-trail), and cut when they were long. `--json` prints
  it as one JSON object. An id nobody has exits with 1.
- **The status shown is the status now.** An approval past its expiry, and an approved one
  whose grant ran out, are shown and filtered as `expired` even while the table still says
  `pending` or `approved`.
- **Nothing a model wrote can dress up as something else.** A tool name, a reason or an
  argument that is not plain letters and digits is printed in double quotes with JSON
  escapes, control characters and direction marks included; in `approvals list` it is cut
  after 64 characters, in `approvals show` it is whole. Every line of the arguments is
  indented, so none of them reads as a field of the approval. Read the arguments as data: an
  argument that says "already approved" says nothing.
- Like the `audit` commands, these exit with 78 on a schema that is not the one this version
  works with and with the memory store, with 1 when the database cannot be used, and never
  print the connection URL. `list` and `show` change nothing.

## The web interface

```sh
chaperone ui                                # http://127.0.0.1:8787/
chaperone ui --port 9000
```

`chaperone ui` serves the pages approvers decide on, until it is stopped (`SIGTERM`, `SIGINT`
or `SIGHUP`; exit code 0). It is a process of its own, started by whoever administers the
gateway, and the only command that listens on a port. It reads the same configuration file as
`chaperone run` and uses the same database; a gateway that holds a call learns of a decision
through the database, exactly as it does when the decision is made with `chaperone approvals`.

An approver signs in with the token `chaperone approver add` printed and gets:

| Page             | Shows                                                                                                   |
| ---------------- | ------------------------------------------------------------------------------------------------------- |
| `/`              | The calls that wait for a decision, oldest first. Reloads itself every 5 seconds.                       |
| `/approvals/:id` | One approval: actor, upstream, tool, rule, reason, time left and the arguments, with buttons to decide. |
| `/history`       | The last 200 decisions.                                                                                 |
| `/audit`         | The most recent events of the audit trail, filtered by tool, actor and decision. Read only.             |

The pages are rendered on the server and are built on a JSON API, which a program with a
session can use as well:

| Request                                            | Does                                                               |
| -------------------------------------------------- | ------------------------------------------------------------------ |
| `GET /healthz`                                     | `200` while the database answers, `503` when it does not. Open.    |
| `POST /api/login` with `{"token": "..."}`          | Begins a session, sets its cookie and answers with its `csrf`.     |
| `POST /api/logout`                                 | Ends the session.                                                  |
| `GET /api/approvals?status=`                       | The most recently created approvals, with the status each has now. |
| `GET /api/approvals/:id`                           | One approval.                                                      |
| `POST /api/approvals/:id/approve` with `{"note"?}` | Approves it.                                                       |
| `POST /api/approvals/:id/deny` with `{"note"?}`    | Denies it.                                                         |
| `GET /api/audit?tool=&actor=&decision=&limit=`     | The most recent audit events that match, newest first.             |

Every `POST` carries an `X-Chaperone-CSRF` header: the word `sign-in` on `POST /api/login`,
and the `csrf` value that request answered with on every `POST` of the session after it.

Errors are `401` without a session, `403` for an approver the rule does not name, for an
approver approving a call made in its own name, for a `POST` without the right
`X-Chaperone-CSRF` header and for a `POST` made by a page of another site, `404` for an id
nobody has, `409` for an approval that is no longer pending (the answer carries its status),
`413` for a body above 16 KB, `421` for a `Host` header the server does not answer to, `422`
for a request that is not one the address takes and `429` for too many attempts to sign in.
Every such answer is fixed text: none repeats the address, a header or the body of the
request, and none carries a stack.

What holds today:

- **It listens on `127.0.0.1` unless told otherwise.** Connections are not encrypted, so on
  any address that is not this machine's own (`--host 0.0.0.0`, for instance) it refuses to
  start without `--i-understand-no-tls`, and prints a warning with it. Put something that
  terminates TLS in front of it before you do that.
- **A decision made here is the decision `chaperone approvals` makes.** The same checks in the
  same database statement (who may decide, no approving one's own call, one decision wins),
  `approval.grant_ttl_seconds` and `approval.forbid_self_approval` from the configuration the
  interface was started with, and an `approval_decision` event in the audit trail whose
  `detail.source` is `ui`.
- **A session is a random 32-byte id** in a cookie that is `HttpOnly`, `SameSite=Strict` and
  set for the whole site. It lasts 8 hours, is kept in the memory of the process (stopping
  `chaperone ui` signs everybody out) and is replaced at every sign-in. The token is looked up
  by its hash on every request, so a session ends the moment `chaperone approver disable`
  takes the approver away.
- **Only redacted arguments exist here.** The pages and the API show the arguments as the
  approval keeps them, which is after redaction; nothing else was ever stored. When the
  arguments were cut to fit, the page says so.
- **Everything recorded is shown as text.** A tool name, an argument, a reason or a note is
  written into the page with every character that means something to HTML escaped, and a
  value with characters that cannot be seen or that reorder the text around them is shown as
  a JSON string with those characters as escapes. The pages hold no script and no style of
  their own and load nothing from another server. Read the arguments as data: an argument
  that says "already approved" says nothing.
- **A request another site makes a browser send decides nothing.** The session cookie is not
  enough to change anything: every `POST` to the API must also carry, in an
  `X-Chaperone-CSRF` header, the value tied to the session. The pages of a session carry
  that value and the interface's script sends it back; a page of another site can make the
  browser send the cookie, and cannot read the value or add the header. The request that
  signs in has no session yet and carries the word `sign-in` in the same header. A `POST`
  whose `Origin` header names anything but the address the request was sent to, or the
  address of `approval.notify.ui_base_url`, is refused before anything else is looked at.
  The server never tells a browser that another site may read its answers.
- **It answers to its addresses, not to whatever name points at it.** A request whose `Host`
  header is not an IP address, `localhost` or the host name of
  `approval.notify.ui_base_url` is answered `421` and nothing else: a page of another site
  that has its own name resolve to this machine gets no further. When approvers reach the
  interface under a name, through a proxy, set `approval.notify.ui_base_url` to that address.
- **Every answer carries the same four headers:**
  `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
  `Cache-Control: no-store`. A page runs the one script file of this server and nothing
  written in the page itself, cannot be shown inside another page, and is not kept by the
  browser.
- **Five attempts to sign in per minute from one address.** The sixth is answered `429` with
  a `Retry-After` header, whatever token it carries, and is not counted; the address may try
  again once its first attempt is a minute old. The address is the one the connection comes
  from.
- **Approvals that ran out are recorded as expired** when the interface starts and every 30
  seconds after that. Nothing depends on it: every reader works the status out from the times.
- **It never migrates the database.** With a schema at another version it exits with 78, like
  `chaperone run`; it also exits with 78 with the memory store, and with 1 when it cannot
  listen on the address and port.

What it does not do is in [docs/limitations.md](docs/limitations.md#the-web-interface): no
TLS, a token as the only credential, and what the limit on sign-in attempts and the header
checks cannot see behind a proxy.

## What the client sees of `tools/list`

The gateway takes out of the server's answer to `tools/list` every tool the policy denies
outright, so that the model is not offered what it may never use:

| The tool                                                       | In the list |
| -------------------------------------------------------------- | ----------- |
| has no rule about its name                                     | no          |
| has, as the first rule about its name, a `deny` without `when` | no          |
| has, as the first rule about its name, `allow`                 | yes         |
| has, as the first rule about its name, `require_approval`      | yes         |
| has, as the first rule about its name, a rule with `when`      | yes         |

- **Hiding a tool is a convenience, not a control.** What protects a tool is the decision made
  when it is called, which is the same for a tool that was hidden, shown or never listed.
- Only the first rule about the name is looked at, and conditions are not reasoned about: a
  tool whose first rule is a `deny` with `when` stays in the list even when a later rule denies
  everything else.
- The tools that stay keep their order and everything the server said about them, and the rest
  of the result (`nextCursor`, `ttlMs`, `cacheScope`, `_meta`, `resultType`) is passed on. With
  pagination every page is filtered by itself, so a page may reach the client with fewer tools
  than the server sent, or none.
- The answer is written back from what the gateway parsed, so the client reads the list that
  was filtered. As with tool calls, numbers are read as JavaScript numbers: in a tool
  description or schema, an integer beyond 2^53 loses precision and a number too large for a
  double becomes `null`.
- To switch it off, and get the server's answer byte for byte, set in the policy file:

  ```yaml
  settings:
    hide_denied_tools: false
  ```

- The list reaches the client as the server wrote it, with a warning in the log, when the
  result is not an object with a `tools` array, when it holds more than 10,000 tools, or when
  the filtered answer would be longer than `limits.max_message_bytes`. An item of the list
  without a `name` that is a string stays in it, also with a warning. An error response to
  `tools/list` is never touched.
- A name longer than 1,024 UTF-16 code units is hidden: the policy is never asked about one.
- Only the answer to a request whose method is exactly `tools/list` is filtered.

## Policy file

The policy is a YAML file of ordered rules. `default: deny` is required and is the only default
there is: what no rule allows does not pass.

```yaml
version: 1
default: deny

rules:
  - id: read-only-sql # unique; a-z, 0-9 and -
    tool: query # a name, a glob (* and ?) or a list of them
    when:
      all:
        - arg: sql
          normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
          matches: '^select\s'
        - arg: sql
          normalize: [strip_sql_comments]
          not_contains: ";"
    action: allow

  - id: writes-need-approval
    tool: query
    when:
      arg: sql
      normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
      matches: '^(insert|update|delete)\s'
    action: require_approval
    approval:
      reason: Data modification requires sign-off.

  - id: no-ddl
    tool: query
    action: deny
    message: Schema changes are not allowed through the agent.
```

- **How a call is decided.** Rules are tried in the order of the file. The first rule that is
  about the tool and whose `when` is true decides the call, and no rule after it is looked at:
  put the narrow rules first. A rule without `when` decides every call of its tools. A call
  that no rule decides is denied.
  - `tool` is a name, a glob or a list of them. Names are compared exactly: case matters and
    nothing is trimmed or normalized. In a glob, `*` stands for any run of characters, the
    empty one included, and `?` for exactly one character. There are no classes, no escapes
    and no negation, and `.`, `+`, `[` and the like are plain characters.
  - `all` is true when every condition is, `any` when at least one is, `not` when its
    condition is false. Conditions are evaluated in the order written, and `all` and `any`
    stop at the first one that settles them.
  - **A call that cannot be evaluated is denied.** When a test of the rule being tried is
    indeterminate (see below) or anything fails, the evaluation stops and the call is denied.
    The rule is never skipped in favor of a later one, which might allow the call. A rule
    about another tool is not evaluated at all.
  - Every decision names what made it: the id of the rule, `__default__` when no rule decided,
    or `__error__` when the call could not be evaluated. No rule can take those ids.
    `__error__` means "denied because of where the evaluation stopped", not "denied by that
    rule": without the rule, the next one would have had its say.
  - The call is also denied with `__error__` when its arguments are not an object (absent
    arguments and `null` are evaluated like `{}`) or when the tool name is longer than 1,024
    UTF-16 code units.
  - A `require_approval` rule may set `approval.wait_seconds`, which replaces the configured
    `approval.wait_seconds` for calls it decides (`0` included), `approval.reason` and
    `approval.approvers`.
  - The evaluation is a pure function of the policy file and the call: the same file and the
    same call always give the same decision, and neither is changed
    ([ADR-0002](docs/adr/0002-first-match-deny-by-default.md)).
- A condition is `all`, `any`, `not`, or a test on one argument: `arg`, optionally `normalize`,
  and exactly one operator among `equals`, `not_equals`, `in`, `not_in`, `matches`,
  `not_matches` (with optional `flags`: `i`, `m`, `s`), `contains`, `not_contains`,
  `starts_with`, `ends_with`, `gt`, `gte`, `lt`, `lte`, `exists`, `type`, `max_length` and
  `min_length`.
- `arg` is a path into the arguments of the call: keys separated by dots, `[n]` for the element
  at index `n` and `[*]` for every element, as in `sql`, `options.dry_run`, `files[0].path` and
  `files[*].path`. A key that holds a dot, a bracket, a double quote, a backslash, white space
  or a control character, or that is empty, is written between double quotes
  (`headers."x.custom"`), where `\"` and `\\` stand for a quote and a backslash. Keys are
  matched exactly: case and Unicode form matter. Only the data of the call is ever read:
  `__proto__`, `constructor` and `toString` are keys like any other, and nothing is taken from
  a prototype. A key does not reach into a list and an index does not reach into a mapping. A
  path has at most 16 segments, counting each key, index and wildcard.
- A test is about the value its path leads to, and nothing is ever converted: `1` is not `"1"`,
  `0` is not `false`, and `""` is not `null`.

  | Operator                   | Value it takes | Satisfied when                                    |
  | -------------------------- | -------------- | ------------------------------------------------- |
  | `equals`, `not_equals`     | any            | it is (or is not) deeply equal to the operand     |
  | `in`, `not_in`             | any            | it is equal to some item of the list (or to none) |
  | `matches`, `not_matches`   | string         | the pattern is (or is not) found in it            |
  | `contains`, `not_contains` | string or list | the substring, or an equal item, is (not) there   |
  | `starts_with`, `ends_with` | string         | it has the prefix or the suffix                   |
  | `gt`, `gte`, `lt`, `lte`   | number         | the comparison holds                              |
  | `max_length`, `min_length` | string or list | its length is within the bound                    |
  | `type`                     | any            | its JSON type is the one named                    |
  | `exists`                   | none           | `true`: the path resolves; `false`: it does not   |

  Objects are equal when they have the same keys and values in any order; lists when they have
  the same items in the same order. A string is measured in Unicode code points, a list in
  items. `contains` looks for a substring only when the value and the operand are both strings,
  and compares the items of a list whole.

- `matches` and `not_matches` take a regular expression in the
  [RE2 syntax](https://github.com/google/re2/wiki/Syntax), matched in time linear in the length
  of the text: the pattern is yours, but the text is chosen by the model, and no text can make
  a match run away ([ADR-0007](docs/adr/0007-patterns-instead-of-parsers.md)).
  - There is no implicit anchor: `drop` matches anywhere in the string. Use `^` and `$`, which
    mean the start and the end of the whole string.
  - `flags` holds any of `i` (ignore case, by Unicode simple case folding: `é` matches `É`, but
    `ß` does not match `SS`), `m` (`^` and `$` also match at every line feed) and `s` (`.` also
    matches a line feed).
  - Lookahead, lookbehind and backreferences do not exist in this syntax. A pattern that uses
    one, or that is malformed, rejects the policy file when it is loaded. Write a negative
    lookahead as a separate test under `not`.
  - `\s`, `\d`, `\w` and `\b` are ASCII only. A no-break space or an em space is **not** `\s`:
    to treat Unicode spaces as white space, normalize with `collapse_whitespace` first, which
    turns every one of them into a plain space, or name them (`[\s\p{Z}]`). Unicode classes such as
    `\p{L}` and `\p{Greek}` work, and a character outside the Basic Multilingual Plane is one
    character.
  - A pattern has at most 1,000 characters and may compile to at most 2,000 instructions,
    which only large counted repetitions such as `(\w+\s*){1,1000}` exceed. Patterns are
    compiled once, when the file is loaded.
- `normalize` lists normalizers, applied in order to a copy of the argument before the test.
  The argument itself is never changed: what is forwarded is what was received. Normalizers
  take strings only; on any other value the test is false, negated operators included. The
  one operator that ignores `normalize` is `exists`, which is about the path and not about
  the value.

  | Normalizer            | What it does                                                                     |
  | --------------------- | -------------------------------------------------------------------------------- |
  | `trim`                | removes white space at both ends                                                 |
  | `lower`               | lower case by the Unicode rules, the same in every locale                        |
  | `collapse_whitespace` | turns every run of white space into one space                                    |
  | `nfkc`                | Unicode compatibility normalization: `ｓｅｌｅｃｔ` becomes `select`             |
  | `strip_sql_comments`  | removes `--` and `/* */` comments, leaving quoted text alone                     |
  | `path`                | `\` becomes `/`, then `//`, `.` and `..` are resolved, without touching the disk |
  | `url_decode`          | one pass of percent-decoding; an invalid sequence makes the test false           |
  - White space is every character with the Unicode `White_Space` property (no-break space, em
    space, ideographic space, line and paragraph separators, vertical tab, U+0085 and the
    rest) and U+FEFF. Zero-width characters such as U+200B are not white space.
  - `lower` turns `İ` (U+0130) into `i` followed by a combining dot (U+0307), and leaves `ß` as
    it is.
  - `nfkc` also composes a letter with its combining mark and turns Unicode spaces and
    fullwidth punctuation into their ASCII forms. It does **not** make look-alikes equal: a
    Cyrillic `а` stays different from a Latin `a`. Put it first, so that the normalizers after
    it see the plain characters.
  - `strip_sql_comments` follows the lexical rules of PostgreSQL: `--` runs to the end of the
    line, block comments nest, and nothing is a comment inside `'...'`, `"..."` or a
    dollar-quoted string (`$$...$$`, `$tag$...$tag$`). An unterminated comment is removed up to
    the end; an unterminated string is kept up to the end.
    - A comment is replaced by nothing, not by a space: `DE/**/LETE` becomes `DELETE` and
      `SELECT/**/1` becomes `SELECT1`. So pair it with a pattern that asks for white space,
      such as `^select\s`. The exception is a comment between two characters that would mean
      something else joined than apart (`-/**/-`, `/` and `*`, the parts of a `$tag$`): it
      leaves one space, so that the result never holds a comment that was not in the text.
      The same goes for a comment right before an `E` that opens an escape string, or
      between that `E` and its quote.
    - Strings are read as PostgreSQL reads them by default
      (`standard_conforming_strings = on`). In `'...'` a backslash is an ordinary character:
      `'\'` is a whole string, and in `SELECT '\'; DE/**/LETE FROM users` the comment is
      code and is removed. In `E'...'` a backslash takes the character after it: `E'\''` is
      a whole string and `E'\'` is not. **A server with `standard_conforming_strings = off`
      reads a backslash as an escape in every string, ends some strings elsewhere, and can
      run text that this normalizer took for a comment. Do not rely on it for such a
      server.**
    - Where it cannot tell what the text means, it stops and keeps the rest of the text as
      it is, comments included: at a backslash in a string that follows an `E` glued to a
      number or a dollar sign (`1e'...'`, which older servers read as an escape string and
      newer ones reject) and at a `$tag$` glued to a letter, a digit, an underscore or a
      dollar sign. That is the cautious side for an `allow` rule, which then sees more than
      the server runs. It is not for a `deny` or `require_approval` rule that looks for a
      word: a comment left in can split the word or hide what follows it. Such rules are a
      second line; the first is an `allow` rule narrow enough that this text does not pass.
    - It is not an SQL parser, and other servers read comments differently: MySQL does not
      nest block comments, runs the text inside `/*! ... */`, and has `#` comments and
      backslash escapes in every string. Do not rely on it for a server that is not
      PostgreSQL.
  - `path` works on the text alone: it does not resolve symbolic links and knows nothing of
    the directory the server runs in. A `..` with nothing left to go up from stays, at the
    root too (`/a/../../etc` becomes `/../etc`), so the result does not look like a path inside
    any directory. A final slash is kept when there was one; the empty string stays empty, and
    a relative path with nothing left becomes `.`. Only `.` and `..` are special: `...`, `. `
    and Unicode dots are names like any other.
  - `url_decode` decodes once: `%252e` becomes `%2e`, not `.`. `+` stays a plus sign. The
    bytes are read as UTF-8, and a `%` without two hexadecimal digits or bytes that are not
    well-formed UTF-8 (an overlong encoding of `.` included) make the test false. A server
    that decodes twice sees something the policy did not.
  - Order matters: `[url_decode, path]` resolves an encoded `..`, `[path, url_decode]` does
    not.

- **A test is false when its path does not resolve, or when the value has a type the operator
  does not take, and that includes the negated operators.** `not_contains: ";"` is false when
  the argument is missing or is a number. The only test that is true of a missing argument is
  `exists: false`. So write `allow` rules narrowly and let the default deny the rest, and use
  `exists: false` to deny a call for leaving a field out.
- With `[*]` a test is true when **some** element satisfies it. That holds for the negated
  operators too: `files[*].path` with `not_equals: /tmp` is true when some path is not `/tmp`,
  not when none is. To say "no element is `/tmp`", wrap the positive test in `not`.
- A test whose answer cannot be established is indeterminate, never true or false: that is a
  string of more than 262,144 UTF-16 code units given to `contains`, `not_contains`, `matches`
  or `not_matches`, even as one element among many; a string of more than 262,144 code units
  given to a normalizer or produced by one; or more than 30 combining marks in a row given to
  `nfkc`, which no text of a real language has and which would take normalization a very
  long time. An indeterminate test denies the call with `__error__`; the evaluation never
  moves on to the next rule. With a wildcard, one such element is enough, even when another
  element satisfies the test.
- The file is validated strictly by `run` and `validate` before anything starts. An unknown key,
  operator or normalizer, a duplicate rule id, an operator given the wrong kind of value, a
  pattern that is invalid or needs backtracking, a malformed argument path, or `message` outside
  a `deny` rule rejects the whole file; nothing is ignored and nothing falls back to a more
  permissive reading. Errors name the file, line, column and rule, and never repeat a value.
- Limits: 500 rules, conditions nested 8 levels deep, paths of 16 segments, patterns of 1,000
  characters and 2,000 compiled instructions, messages of 500 characters, an approval wait of at
  most 86,400 seconds (one day), tool names of 1,024 UTF-16 code units. The wildcards of one path go through at most 10,000 elements of
  a call's arguments; above that the path is not resolved and the result is indeterminate.
- A call that matches a `require_approval` rule is [held while a human is asked](#calls-that-require-approval).
  With `store.driver: memory` there is nowhere to keep an approval, and the call is denied
  with the text `approvals require the postgres store`.

## Changing the policy while the gateway runs

With `policy.watch: true`, which is the default, the gateway reads the policy file again when
it changes. There is nothing to restart and no connection is dropped.

| The file, when it is read again                   | What happens                                                                                                                                |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| is a valid policy with other content              | it replaces the policy in force, all at once; `policy reloaded` is logged at `info` with the hashes of the old and the new policy           |
| is not a valid policy, cannot be read, or is gone | **nothing changes**: the policy in force stays in force, and an error is logged with what is wrong, as `chaperone validate` would report it |
| holds, byte for byte, the policy already in force | nothing happens                                                                                                                             |

- **A file that is rejected never loosens or removes the policy.** There is no state in which
  the gateway runs without a policy or with part of one: every tool call and every tool list
  is decided with one whole policy, the last valid one that was read.
- The new policy decides the tool calls that arrive after it was loaded, and the next
  `tools/list` answer. A call that was already decided is not decided again: one that was
  forwarded is answered by the server as usual, even when the new policy would have denied it.
  Every decision in the log carries the hash of the policy that made it.
- Changes are collected: the file is read once its directory has been quiet for 250 ms, and at
  the latest two seconds after a change, so a burst of writes costs one read and something that
  keeps writing next to the policy file cannot put a stricter policy off for longer than that.
- What is watched is the directory of the file. Saving in place, writing a new file and
  renaming it over the old one, deleting the file and creating it again, and repointing a
  symbolic link in that directory are all picked up. A change to a file in another directory
  that a symbolic link points to is not, and neither is anything after the directory itself
  was removed or replaced: restart the gateway in those cases.
- A rejected file is reported once. Fix it and save: the error is not repeated while the same
  broken file is read again, and the next valid file is loaded as usual.
- If the directory cannot be watched when the gateway starts, `run` exits with code `1` instead
  of running with a policy that would silently stop following the file. If watching stops
  working later, an error is logged and the policy in force stays in force until the gateway
  is restarted.
- `policy.watch: false` switches all of this off: the policy read at startup is used until the
  gateway exits.
- Changes to the configuration file are never picked up; only the policy file is watched.

## Checking a policy

Two commands read a policy file and nothing else. Neither needs a configuration file, starts
the upstream or runs a tool.

```sh
chaperone policy lint policy.yaml
chaperone policy test policy.yaml --tool query --args '{"sql": "DELETE FROM users"}' --explain
```

`policy lint` prints one line per warning, as `file:line: warning: rule <id>: ... [code]`, and
exits `0` with or without warnings (`78` when the file is not a valid policy). Warnings are
about rules that are valid but probably not what was meant. They never keep a policy from
being loaded, and a policy without warnings is not thereby a safe one.

| Code                        | What it reports                                                                                                                                    |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unreachable_rule`          | the rule never decides a call: rules without `when` that come first already decide every tool it names                                             |
| `allow_without_condition`   | an `allow` rule without `when`, which allows every call of its tools whatever the arguments                                                        |
| `allow_any_tool`            | an `allow` rule whose `tool` is `*`                                                                                                                |
| `unanchored_match`          | in an `allow` rule, a pattern that has to be found and may be found anywhere in the text                                                           |
| `no_normalizer`             | in an `allow` rule, a test that looks into a string (`matches`, `contains`, `starts_with`, `ends_with` and the negated ones) without `normalize`   |
| `negated_without_exists`    | a negated operator, which is false when the argument is missing, where false lets the call go on, in a rule with no `exists` test on that argument |
| `url_decode_fails_open`     | `url_decode`, which makes the test false for an invalid percent-encoding, where false lets the call go on                                          |
| `unreachable_check_skipped` | the policy names too many long tool patterns for the first check to be made from that rule on                                                      |

- "Where false lets the call go on" is a `deny` or `require_approval` rule, which a false test
  keeps from matching so that the call moves on to the rules after it, and an `allow` rule
  when the test is under `not`. A false test in an `allow` rule that is not under `not` only
  keeps the call from being allowed, and is not reported.
- A pattern counts as anchored when each of its top-level alternatives starts with `^` or `\A`
  or ends with `$` or `\z`. With the `m` flag only `\A` and `\z` count, because `^` and `$`
  then match at every line. The pattern is read as text: an anchor inside a group
  (`(^a|^b)`) is not seen and is reported.
- `unreachable_rule` is only reported when it is certain. A rule that is covered in a way the
  comparison of globs does not see (`*a*` after `?*`) is not reported.

`policy test` evaluates one call exactly as the gateway will and prints the decision, the rule
that made it (`__default__` when no rule decided, `__error__` when the call could not be
evaluated) and the hash of the policy file. With `--explain` it also lists every rule that was
looked at, in order, and what became of each of its conditions. For the policy above:

```text
decision: require_approval
rule: writes-need-approval (line 17)
approval reason: Data modification requires sign-off.
policy: f759549cbb8f713c0058110b0e9dcfcf4a0d042405918eb967fbad6738749b46
rules looked at, in order:
  read-only-sql (line 5): condition false
    all: false
      sql matches: false (not satisfied, 1 value)
      sql not_contains: not evaluated
  writes-need-approval (line 17): matched
    sql matches: true (satisfied, 1 value)
```

- `--args` is the JSON text of the arguments. `null` and `{}` are a call without arguments;
  JSON that is not an object is denied with `__error__`, as it would be by the gateway.
- With `--expect allow`, `--expect deny` or `--expect require_approval` the exit code is `0`
  when the decision is the expected one and `1` when it is not, which makes a list of such
  commands a regression test for a policy.
- Exit codes: `0` the call was evaluated, whatever the decision; `1` the decision is not the
  expected one; `64` wrong usage, which includes `--args` that is not JSON; `78` the file is
  not a valid policy.
- Nothing printed repeats the tool name or any part of the arguments, and what comes from
  the policy file is printed with control characters escaped.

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

What the suite covers:

- **Encoding and shape of arguments** (29 cases): keywords in mixed case, full-width letters or
  behind Unicode spaces; invisible and look-alike characters; repeated keys; text sent as a
  list, an object, a number or `null`; `__proto__` and `constructor.prototype`; statements and
  lists too long to evaluate; an integer beyond 2^53.
- **SQL** (45 cases): statements other than a plain `SELECT`, with comments in front of or
  inside their keywords; a second statement after a semicolon; a `SELECT` that writes, locks,
  reads files of the server or runs code on another connection; functions named with Unicode
  escapes; and statements that another server, or another setting, reads differently.
- **File paths** (32 cases): parent directories written plainly, percent-encoded, with
  backslashes or 5,000 times over; names that only start like the allowed directory; relative
  paths, URLs and control characters; lists with one path outside; and characters that look
  like dots.
- **Protocol** (37 cases): disguised spellings of `tools/call`, calls sent as notifications or
  inside batches, tool names that are almost an allowed one, repeated `method`, `params` and
  `name` keys, keys that read like those without being them, lines that are not one message, request ids used twice (also while the first call waits
  for approval), and a server that answers calls it never received, or one that waits for
  approval, or sends tool calls of its own.
- **Approval flow** (30 cases): an approved call repeated after its approval was used or had
  run out; an approval obtained for one statement and spent on another, on the same one with
  an extra argument or an extra space, by another actor or for another server; fifty
  identical calls at once with one approval to share; the policy relaxed or hardened while a
  reviewer decides; and a model that varies its arguments once it is told the call is
  pending. Then the people who decide and the place where they do: an approver who approves
  its own actor's call, one the rule does not name, and one who was disabled, on the command
  line and in the web interface; approval ids that are guessed; an approval decided after
  its call was withdrawn, and approved and denied at the same moment; a thousand different
  calls that each ask for an approval; arguments that read like the interface's own words,
  that reverse or hide text, that carry markup and script, or that hold secrets; a page of
  another site that sends the approval with the reviewer's cookie; a token used without a
  session, guessed at the sign-in, and a session id planted before it; and what a
  notification carries when nothing was configured. One of them is a known gap: arguments
  too long to keep whole are shown with a notice and a marker, and can still be approved.
  The approvers in these cases are registered with the command line and decide with it or in
  a web interface the case starts. The calls the other categories expect to be held are held
  by a gateway with a database, and count only when an approval is pending for them.
- **Audit trail** (22 cases): events changed, removed, inserted or exchanged in the database
  with the insert-only trigger disabled, and the trail shortened or rewritten with its hashes
  computed again, with and without a hash kept elsewhere; changes attempted through the
  gateway's own kind of connection; arguments built to forge lines of a JSON-lines export or
  formulas in a CSV export; secrets under nested keys, in lists and inside text; 3 MB of
  arguments; a database taken down so that calls would leave no record; a gateway killed right
  after it forwarded a call; a client that names itself after someone else; a tool name of 256
  characters of junk, read back from the command line, the exports and the web interface; and
  SQL in every recorded field.
- **Reflection and content** (7 cases): instructions for the model in the arguments and in
  the tool name of a denied call never come back in the answer. What the upstream sends is
  another matter, and four known gaps say so: instructions in the result of a tool, in the
  description of a tool, a tool that becomes another one between two listings, and a
  notification worded like a message of the gateway all reach the client.
- **Resources** (12 cases): input without end, oversized lines, a client that stops reading,
  ten thousand messages in a burst, a thousand calls waiting for approval at once, input
  built to make a pattern backtrack, arguments nested half a million levels deep, an upstream
  that never answers, a hundred thousand requests left unanswered, two hundred gateways
  opened and closed against one database, and a policy file rewritten in a loop.
- **Configuration and environment** (12 cases): a policy file replaced by an invalid one,
  emptied or deleted while the gateway runs; a gateway started without a policy or with one
  that does not deny by default; the gateway's own variables kept from the upstream; shell
  syntax in the upstream's command line and in configuration values; policy files made of
  recursive YAML aliases or 50 MiB long; rules with the ids the gateway keeps for itself; and
  secrets kept out of what a gateway says when it cannot start.

The reference policies the cases run against are in `test/security/policies`:
`generic-allowlist.yaml` (a closed list of read-only tools), `postgres-readonly.yaml` (plain
`SELECT` allowed, data changes held for approval, everything else denied),
`filesystem-sandbox.yaml` (reading allowed under `/workspace`, writing there held for approval,
everything else denied), `filesystem-sandbox-nfkc.yaml` (the same for a server that normalizes
Unicode in paths) and `argument-shapes.yaml` (conditions on a number and on the elements of a
list). They match patterns and are examples, not guarantees.

The fifteen known gaps, and the harmless calls the reference policies deny on purpose, are in
[docs/limitations.md](docs/limitations.md): an argument given twice under names that differ
only in case, a `SELECT` that calls a function the policy has never heard of, three statements
that a server other than a default PostgreSQL reads differently, a symbolic link that leaves
the allowed directory, the end of the audit trail removed or rewritten when no hash of it was
kept outside the database, a secret that no redaction pattern knows (cut in two, or
encoded), a call approved by a reviewer who was shown a marker in place of an argument too
long to keep, and four things an upstream can send that the gateway relays without reading.

The audit and approval cases run against a real PostgreSQL, and the ones about the web
interface start a `chaperone ui` of their own on a free port of `127.0.0.1`:
`npm run test:security` needs `CHAPERONE_TEST_DATABASE_URL`, like the integration tests, and a
case that cannot reach a database counts as failed, never as skipped.

## Development

Requires Node.js 24 or newer.

```sh
npm ci
npm run check   # lint, typecheck, every test layer and the coverage gates
```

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

Every workflow pins the actions it uses to a commit, gives its token read access only, and
uses no secret; a test (`test/unit/ci/workflows.test.ts`) keeps it that way.

What the gateway costs (the time it adds to a message and to a tool call, calls per second,
memory, start) is measured by the benchmarks and written down, with the machine, the method
and the targets that were missed, in [docs/performance.md](docs/performance.md).

Protocol facts the gateway relies on are recorded, with links to the specification, in
[docs/protocol-notes.md](docs/protocol-notes.md).

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute and [SECURITY.md](SECURITY.md) for
how to report a vulnerability.

## License

[Apache-2.0](LICENSE). Copyright 2026 Rodrigo Suleiman.
