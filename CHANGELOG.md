# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2027-01-02

First release. The entries below were written as the work went in and are in that order:
where an early entry says that something is not enforced, not used or not recorded yet, a
later entry adds it.

### Added

- Project scaffold: strict TypeScript (ESM), ESLint, Prettier, Vitest with fast-check, and
  coverage gates that fail the build.
- `chaperone` executable with `--version` and `--help`.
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
- Configuration file (`chaperone.config.yaml`), named by `--config` or `CHAPERONE_CONFIG`:
  strict validation in which an unknown key is an error, defaults, `${VAR}` and
  `${VAR:-default}` interpolation that is never recursive and never executes anything, and
  errors that name the file, line, column and key without ever repeating a value. YAML tags
  and recursive aliases are refused, and file size, depth and alias expansion are bounded.
- `chaperone run`: the stdio gateway as a command. It starts the configured upstream, or the
  command given after `--`, relays until either side goes away, writes nothing but protocol
  messages to stdout and logs JSON lines to stderr. `SIGTERM`, `SIGINT` and `SIGHUP` end the
  upstream in stages before the gateway exits. The exit code is the upstream's own, 1 when a
  signal ended it or it never started speaking, and 78 when the configuration or the policy
  file cannot be used.
- `chaperone validate`: checks the configuration and the policy file without starting
  anything. Exit code 0 or 78.
- The upstream supervisor gives up on a process that is still running after `SIGKILL` (a
  signal that could not be delivered) and reports it, so that the gateway exits with an error
  instead of waiting forever.
- ADR-0008: one connection, one upstream; processes coordinate only through the database.
- Protocol era detection: the gateway follows which family of protocol revisions the client
  speaks without taking part in the handshake. An `initialize` request makes the connection
  legacy, with the client's name and version from the request and the protocol revision from the
  upstream's answer; a request whose `_meta` names a protocol revision is modern on its own,
  so both kinds can alternate on one connection. A `tools/call` with neither is treated as
  legacy, with a warning logged once. Client name, client version and protocol revision are
  cut at 256 characters, and the trace id is read from a well-formed W3C `traceparent`.
- Tool-result builder for the answers the gateway will produce itself: a text block with
  `isError: true`, plus `resultType: "complete"` only when the request was modern.
- End-to-end tests with the official MCP SDKs: a 1.x client and server (legacy era) and a 2.x
  client and server (modern era) talk through the compiled gateway. They cover connecting,
  listing and calling tools, resources and prompts, progress notifications, cancellation, the
  2.x client's version negotiation against either server, and shutdown without leftover
  processes. The SDKs are development dependencies only.
- Attack suite: cases are YAML files under `test/security/cases`, each naming an attack and
  what must happen to it (`blocked`, `approval`, `allowed` or `known_gap`). `npm run
test:security` runs them against the compiled gateway and writes `docs/security-report.md`
  with the totals per category, the block rate, the false positive rate and the known gaps. A
  case that does not have the result it expects, or cannot be run, fails the run. A workflow
  runs the suite on every push and pull request and publishes the report as an artifact.
- First attack cases, on resource exhaustion: 1 GiB without a line feed from the client and
  from the upstream, a single line of 100 MiB from the upstream, and a client that stops
  reading while the upstream keeps sending.
- Policy file loader: the policy is validated strictly before anything starts, by `run` and by
  `validate`. `default: deny` is required and is the only default accepted; an unknown key, a
  rule id that is malformed, reserved or used twice, an unknown action, operator or normalizer,
  a condition without exactly one operator, an operator given the wrong kind of value, an empty
  `all` or `any`, `message` outside a `deny` rule or `approval` outside a `require_approval`
  rule each reject the whole file. Limits: 500 rules, combinators nested 8 deep, patterns of
  1,000 characters, messages of 500, an approval wait of 86,400 seconds (one day), which also
  bounds `approval.wait_seconds` in the configuration. Every problem is reported at once with file, line, column
  and the id of the rule it is in, and no message repeats a value from the file. The loaded
  policy is immutable and carries the SHA-256 of the file's bytes. Rules are not enforced yet.
- Argument paths: `arg` is parsed when the policy is loaded (keys separated by dots, `[n]`,
  `[*]`, and quoted keys such as `headers."x.custom"`), and a malformed path or one with more
  than 16 segments rejects the file, with the character where it goes wrong. A path is resolved
  against the arguments of a call using own data properties only, so `__proto__`, `constructor`
  and inherited names are plain keys and no accessor is ever called. The wildcards of one path
  go through at most 10,000 elements; above that the result is indeterminate.
- Policy operators: `equals`, `not_equals`, `in`, `not_in`, `contains`, `not_contains`,
  `starts_with`, `ends_with`, `gt`, `gte`, `lt`, `lte`, `exists`, `type`, `max_length` and
  `min_length` are applied to what an argument path leads to, without any type coercion.
  Equality is deep, ignores the order of object keys and reads own data properties only; string
  length is counted in Unicode code points. A test is false when the path does not resolve or
  the value has a type the operator does not take, negated operators included, and only
  `exists: false` is true of a missing argument. With a wildcard a test is true when some
  element satisfies it. A string longer than 262,144 code units given to `contains` or
  `not_contains` makes the test indeterminate.
- Policy patterns: `matches` and `not_matches` take a regular expression in the RE2 syntax,
  with the flags `i`, `m` and `s`, and are matched in time linear in the length of the text,
  without backtracking, so that no argument can stall the gateway. There is no implicit anchor.
  Patterns are compiled once, when the policy is loaded: a pattern that is malformed, that uses
  lookahead, lookbehind or a backreference, or that compiles to more than 2,000 instructions
  rejects the file, with the line and column of the pattern and without repeating it. A string
  longer than 262,144 code units makes the test indeterminate. `\s`, `\d`, `\w` and `\b` are
  ASCII only; Unicode classes such as `\p{L}` are supported. New runtime dependency: `re2js`.
- Policy normalizers: `trim`, `lower`, `collapse_whitespace`, `nfkc`, `strip_sql_comments`,
  `path` and `url_decode` prepare a copy of a string argument for its test, in the order
  listed, and never change what is forwarded. White space is the Unicode `White_Space`
  property plus U+FEFF, so `collapse_whitespace` turns every Unicode space into the plain space
  that `\s` matches. `strip_sql_comments` follows the lexical rules of PostgreSQL (nested block
  comments, quoted and dollar-quoted text left alone) with its default settings: a backslash
  is an ordinary character in `'...'` and an escape in `E'...'`. It keeps the rest of the text
  as it is where even that server has no single reading of it. `path` resolves `.`, `..`, `//` and `\`
  without touching the disk and keeps a `..` that goes above the root. `url_decode` decodes
  once, as UTF-8, and an invalid sequence makes the test false. A value that is not a string
  makes the test false; a string of more than 262,144 code units before or after any
  normalizer, or more than 30 combining marks in a row given to `nfkc`, makes it indeterminate.
- Policy evaluation: a tool call is decided by the first rule, in file order, that is about
  the tool and whose `when` is true; a call that no rule decides is denied (`__default__`).
  Tool names are compared exactly, with `*` and `?` as the only glob characters. `all` and
  `any` stop at the first condition that settles them. A call that cannot be evaluated (a test
  that is indeterminate, anything that fails, arguments that are not an object, a tool name of
  more than 1,024 code units) is denied with `__error__`, and the rule in question is never
  skipped in favor of a later one. A decision carries the action, the rule id, the rule's
  message, the approval options (the rule's wait replaces the configured one) and the hash of
  the policy file. An explanation of a decision lists every rule that was looked at and what
  each of its conditions came to, without repeating the tool name or any argument. The
  evaluation is pure; the gateway does not apply it to calls yet.
- `chaperone policy lint <file>`: warns about rules that are valid but probably not what was
  meant: a rule that never decides a call because rules without `when` before it cover every
  tool it names, an `allow` rule without `when`, `tool: "*"` with `allow`, an unanchored
  pattern or a string test without a normalizer in an `allow` rule, a negated operator
  without an `exists` test on the same argument, and `url_decode`, where a false test lets the
  call go on. Warnings carry the rule id and line and never keep a policy from loading; the
  exit code is 0 with or without them.
- `chaperone policy test <file> --tool <name> --args <json>`: prints what the policy decides
  about one call, and the rule that decided, without running anything. `--explain` lists
  every rule that was looked at and what became of each condition; `--expect <action>` turns
  the exit code into 0 or 1. `--args` that is not JSON exits with 64. Nothing printed repeats
  the tool name or the arguments.
- ADR-0002: first matching rule wins; deny by default.
- Policy enforcement in `chaperone run`: every `tools/call` request is decided by the policy
  file before anything reaches the upstream. An allowed call is forwarded; a call denied by a
  rule, matched by no rule or impossible to evaluate is answered by the gateway with a tool
  result that says `isError: true` and a fixed text (plus `resultType: "complete"` for a
  `2026-07-28` request), and never reaches the upstream. A denial carries the id and the
  `message` of the rule and never repeats the tool name or the arguments. A request whose
  `params`, `params.name` or `params.arguments` are not those of a tool call is answered with
  `-32602`. A call that requires approval is denied until approvals exist. Decisions are
  logged with the rule id and the policy hash.
- An allowed `tools/call` is forwarded as the request written back from what was parsed and
  evaluated, not as the line the client sent, so repeated keys, unusual escapes and numbers a
  double cannot hold reach the upstream exactly as the policy saw them. A call that would be
  longer than `limits.max_message_bytes` once written back is denied.
- ADR-0003: forward what was evaluated.
- `tools/list` filtering: the gateway takes out of the server's answer to `tools/list` every
  tool the policy denies outright, which is a tool no rule is about or whose first rule is a
  `deny` without `when`. The tools that stay keep their order and content, the rest of the
  result is passed on, every page is filtered, and the answer is written back from what was
  parsed. `settings.hide_denied_tools: false` in the policy file switches it off. A result that
  is not a list of tools, a list of more than 10,000 tools, an answer that would be longer than
  `limits.max_message_bytes` once written back and an error response are relayed as the server
  wrote them. Hiding is a convenience: a hidden tool is denied when it is called, like any
  other the policy denies.
- Policy reloading: with `policy.watch: true` (the default), `run` reads the policy file again
  when it changes, 250 ms after its directory went quiet and at the latest two seconds after a
  change. A valid file replaces the policy in force at once, for tool calls and tool lists
  alike, and is logged with the hashes of the old and the new policy. A file that is invalid,
  unreadable or gone changes nothing: the policy in force stays in force and the problems are
  logged as an error, once. Calls already decided are not decided again. `run` exits with
  code `1` when the directory of the policy file cannot be watched.
- Attack suite: 68 new cases on the encoding and shape of arguments, on the protocol and on
  reflection of what a denied call carried, run against the compiled gateway with three
  reference policies (`generic-allowlist.yaml`, `postgres-readonly.yaml` and
  `argument-shapes.yaml` in `test/security/policies`). Cases that are one tool call judged by
  a policy now run. One case records a known gap: an argument given twice under names
  that differ only in case is forwarded with both, and a server that reads names loosely may
  run the one the policy did not evaluate.
- A message from the client whose envelope could be read in two ways is never relayed,
  whatever its method: one that writes `jsonrpc`, `id` or `method` more than once at its top
  level, or that has a member there that reads like `jsonrpc`, `id`, `method` or `params`
  without being it (another case, full-width letters, invisible characters). A request is
  answered with `-32600` and a notification or a response is dropped. Before, a message with
  `tools/call` as the first of two `method` keys, or under a `Method` key, was relayed as
  received, and a server whose JSON parser keeps the first value or ignores case would have
  run a tool call the policy never saw.
- Canonical JSON and call fingerprints (not used by the gateway yet): one text for every way
  of writing the same JSON data, following RFC 8785 (members sorted by UTF-16 code unit at
  every depth, no white space, numbers in their shortest form with `-0` as `0`, strings with the fewest
  escapes), and the fingerprint of a tool call, which is the SHA-256 of the canonical JSON of
  its upstream name, tool name and arguments. Arguments that are absent, `null` or `{}` have
  the same fingerprint; any other difference, down to the type of one value, gives another.
  Keys such as `__proto__` are data, no accessor or `toJSON` method is called, and a value
  that is not JSON data, that contains itself or whose canonical text would pass 33,554,432
  code units is refused. Unlike the RFC, a string with an unpaired surrogate is accepted and
  written with a `\udxxx` escape, so that everything a JSON parser produces has a canonical
  form.
- Redaction of tool-call arguments, for what will be recorded and shown (`src/redaction`).
  Under a key whose name matches a key pattern, at any depth, the whole value becomes
  `"[REDACTED]"`; the built-in patterns cover passwords, secrets, tokens, API keys,
  authorization headers, cookies, credentials, private keys and session ids, are searched for
  anywhere in the name without regard to case (so `db_password` and `max_tokens` both match),
  and see through full-width letters and invisible characters. Inside every other string,
  JSON Web Tokens, `Bearer` tokens, AWS access key ids, PEM private keys (header to footer)
  and the password of a URL become `[REDACTED]`. When the result takes more than
  `audit.max_arg_bytes` as JSON text, its longest strings become `"[TRUNCATED n bytes]"` until
  it fits, and when that is not enough only `{"_truncated": true}` is kept. Nesting deeper
  than 128 levels is cut. Redaction never changes what it is given, never throws, and always
  gives JSON within the limit. Nothing in the gateway uses it yet.
- `audit.redact_keys` and `audit.redact_values` are compiled when the configuration is loaded,
  for the same linear-time engine as policy patterns: a pattern that is not valid, uses
  lookaround or a backreference, is too complex, is longer than 1,000 characters or matches
  the empty text is a configuration error with its file, line and column, and so are a list of
  more than 100 patterns and an `audit.max_arg_bytes` below 19.
- Store: one interface for what the gateway keeps beyond a tool call (the audit trail and the
  approvers) with two drivers that pass the same contract tests. The PostgreSQL driver sends
  every value as a parameter, keeps at most five connections with time limits to connect and
  per statement, bounds how many operations may wait, serializes appends to the audit trail
  across processes with an advisory lock and chains each event to the one before it with
  SHA-256. Strings PostgreSQL cannot hold (a NUL character, half of a surrogate pair) are
  escaped when written and restored when read, so that no event is lost because of what it
  contains. The memory driver keeps the most recent 10,000 events and is for tests and for
  trying the gateway. An audit event larger than 1 MiB is refused.
- Database migrations: numbered, forward-only SQL files, each applied in a transaction under
  a lock, so that concurrent runs do not conflict and a failed migration leaves nothing
  behind. The first one creates the audit, approval and approver tables.
- `chaperone db migrate` and `chaperone db status`. `status` exits 0 when the schema is the
  one this version works with and 1 when it is not.
- `chaperone run` opens the store at startup and never migrates it: with `store.driver:
postgres` it exits with 78, saying to run `chaperone db migrate`, on a schema that is not the
  one it works with, and with 1 when the database cannot be used. Nothing is written to the
  database yet.
- Docker Compose file and `npm run db:up` / `db:down` for a development database. The
  integration tests of the store run against a real PostgreSQL, in continuous integration on
  Linux and macOS; there a missing database is an error, not a skip.
- ADR-0006: PostgreSQL as the only durable store.
- Audit trail: every tool call leaves a `call_decision` event, committed before anything is
  sent to the upstream, and a `call_completed` event with how it ended, how long it took and
  the size of the answer. Events carry the actor, the operating system user, the upstream,
  what the client says of itself, the request id with its type, the trace id, the rule and
  the policy hash, the arguments redacted and cut, and the fingerprint of the arguments as
  they were evaluated. The result of a tool is never recorded.
- A call the policy allows whose decision cannot be recorded is denied with
  `Blocked: the audit log is unavailable.`; `audit.on_failure: allow` forwards it instead,
  with a warning at startup. An event that did not get into the trail is logged whole, as an
  error. A call whose arguments have no canonical form is never forwarded.
- Calls the gateway refuses to carry (malformed, sent as a notification, a disguised method,
  an envelope that could be read as a tool call, a reused id) are recorded as denied under
  the rule id `__malformed__`.
- `gateway_start`, `gateway_stop` and `policy_reload` events. With `audit.on_failure: deny`
  the gateway does not start when its start cannot be recorded.
- With `store.driver: memory`, every audit event is written to stderr as one JSON line,
  whatever the log level.
- Security suite: 45 SQL cases and 32 file path cases, with the reference policy
  `filesystem-sandbox.yaml` and its variant for servers that normalize Unicode in paths. The
  suite now has 149 cases.
- `docs/limitations.md`: the known gaps of pattern-based policies, the false positives the
  reference policies accept, and the limits of what is forwarded and of the audit trail.
- The `audit_events` table is insert-only: a trigger refuses every `UPDATE`, `DELETE` and
  `TRUNCATE` on it. This is schema version 2: run `chaperone db migrate` once before starting
  the gateway on an existing database, or `chaperone run` exits with 78.
- Verification of the audit trail's hash chain: reading the trail in order finds the first
  event that was changed, removed, inserted or moved, and, given the hash the trail ended at,
  events removed from its end.
- ADR-0004: write-ahead audit with a hash chain.
- `chaperone audit tail` (`-n`, `--follow`, `--json`): the most recent events of the audit
  trail, one line each, with every recorded value that is not plain text quoted and escaped
  so that it cannot forge a field, a line or a terminal command.
- `chaperone audit export --format jsonl|csv` (`--since`, `--until`, `--out`): the whole
  trail in the order it was recorded, read and written a page at a time. One JSON line is
  always one event; CSV cells that a spreadsheet would read as a formula get an apostrophe in
  front. `--out` creates a file readable by its owner only, never replaces one, and removes
  it when the export cannot be completed.
- `chaperone audit verify` (`--expect-head`): checks the hash chain of the whole trail. Exit
  code 0 when it is intact; 1 with the position of the first event that does not fit, and 1
  when the trail could not be read to its end.
- `chaperone audit head`: the position and hash of the last event, to be noted outside the
  database and given to `audit verify --expect-head` later.
- Approval state machine (`src/approval`), not used by the gateway yet: the six statuses of an
  approval and the only steps between them (a pending approval is approved, denied, cancelled
  or expires; an approved one is consumed once or expires with its grant; nothing leaves a
  final status), as a pure function of the approval, the step and the time the step is taken.
  An approval that lists its approvers is decided by one of them only; the approver named like
  the actor cannot approve when self-approval is forbidden, and can still deny. Names are
  compared exactly. Expiry needs nobody to record it: past its time, a pending approval can no
  longer be decided and a grant can no longer be consumed, whatever status is stored.
- Approval store, not used by the gateway yet: both store drivers create, find, list, decide,
  cancel, consume and expire approvals. On PostgreSQL every step is one `UPDATE` that names the
  status it starts from, so of the steps that race for an approval exactly one takes effect:
  one consumer of a grant, one decision, either the approval or the cancellation. The
  conditions are those of the state machine, and both drivers are tested against it step by
  step. Every change is announced on the `chaperone_approvals` channel with the id of the
  approval; `waitForChange` hears it on a single listening connection per process, opens that
  connection again when it is lost, and reads the approvals it waits for every two seconds in
  case an announcement was missed. At most 1,000 calls wait at once. No schema change.
- A policy rule may list at most 1,000 `approval.approvers`; a longer list is refused when the
  policy is loaded.
- `chaperone approver add <name>`, `list` and `disable <name>`: the people who may decide
  approvals. `add` makes a token of 32 random bytes, prints it once and stores only its
  SHA-256; a token that could not be written to the output is taken back by disabling the
  approver, with exit code 1. A name (1 to 64 characters from `a-z`, `0-9` and `-`) is never
  given to a second token. `list` prints names, state and dates, never a token hash.
  `disable` is for good, and exits with 0 for an approver that is already disabled and with 1
  for a name nobody has.
- Attack suite: 22 cases about the audit trail (171 cases in all). Events changed, removed,
  inserted and exchanged in the database are found by `audit verify` at their position; a
  trail shortened or rewritten with its hashes computed again is found with `--expect-head`
  and, as a documented gap, not without it; changes through the gateway's kind of connection
  are refused by the trigger; exports keep one record per event whatever the arguments hold,
  and CSV cells never begin as a formula; secrets under nested keys, in lists and inside text
  are redacted, and a secret cut in two or encoded is, as a documented gap, not; a call whose
  decision cannot be recorded because the database is gone is denied; a gateway killed after
  forwarding leaves the unpaired decision; SQL in every recorded field has no effect. The
  suite now needs a PostgreSQL (`CHAPERONE_TEST_DATABASE_URL`), and its workflow starts one.

- Waiting for approval: a `tools/call` that matches a `require_approval` rule is held instead
  of denied. The gateway records a pending approval in PostgreSQL (the fingerprint of the
  call, its redacted arguments, the rule, its reason and who may decide) and an
  `approval_requested` audit event, then waits for the decision for the rule's `wait_seconds`
  or `approval.wait_seconds`, never past the approval's expiry. Approved within the wait, the
  call is forwarded exactly as it was evaluated, after the grant was used (once) and recorded
  as a second `call_decision`, and only if the policy in force at that moment does not deny
  it. Denied, still pending, expired, over `approval.max_pending` or lost to a database that
  cannot be used, the client gets a fixed answer with the id of the approval. A waiting call
  blocks nothing else; a cancellation, the client closing its end or the gateway stopping
  cancels the approval; a client that sent a progress token gets a progress notification every
  10 seconds. `call_completed` now says `approval_granted`, `approval_denied`,
  `approval_pending`, `approval_expired` or `approval_cancelled`. With `store.driver: memory`
  such a call is still denied at once.
- Grants and shared approvals: a call that was approved after its wait ran out goes through
  when the identical call (same server, tool, arguments in any key order, and actor) is
  repeated within `approval.grant_ttl_seconds`, without anybody being asked again. The grant
  is used once: of identical calls that arrive together, from one gateway process or several,
  exactly one is forwarded and the others ask. Identical calls share one pending approval
  instead of creating one each; when it is approved, one goes on and the others ask again
  within what is left of their wait. Finding the pending approval, checking
  `approval.max_pending` and creating the approval are now one step in the database, taken in
  turn by the calls of one actor, so the limit holds across gateway processes. A cancelled
  call cancels the approval only when no identical call of the same gateway waits for it.
- `approval.ttl_seconds` and `approval.grant_ttl_seconds` are limited to 31,622,400 seconds
  (366 days); a larger value used to load and then fail when an approval was created.
- `chaperone approvals list`, `show <id>`, `approve <id>` and `deny <id>`: approvals can be
  decided. `approve` and `deny` take the approver's token from the `CHAPERONE_APPROVER_TOKEN`
  environment variable only, never from the command line, and refuse in the same words a
  value that is not a token, a token nobody holds and the token of a disabled approver. A
  decision is recorded once, by an approver the rule lets decide, with an optional `--note`
  of up to 1,000 characters; an approver may not approve a call made on its own behalf unless
  `approval.forbid_self_approval` is `false`. Every decision writes an `approval_decision`
  event to the audit trail, and the exit code is 0 only when both were recorded. `list`
  (`--status`, `--json`) and `show` (`--json`) print the status an approval has now and the
  arguments as they are kept, redacted, with everything a model chose escaped.
- Attack suite: 12 cases about the approval flow (an approval replayed, spent on other
  arguments, by another actor, for another server or after it ran out; fifty identical calls
  with one approval; the policy changed while a reviewer decides; arguments varied after a
  "pending" answer), decided by a registered approver through the command line, and one more
  protocol case (the id of a call that waits for approval used again). A case that expects a
  call to be held now runs against a gateway with a database and requires a pending approval.
- ADR-0005: approval by waiting, then deferring to a retry, and why not multi round-trip
  requests, elicitation or tasks in this version.
- `chaperone ui [--host <address>] [--port <port>]`: a web interface for approvers, served by
  a process of its own, the only one that listens on a port. An approver signs in with a token
  and gets a session (a random 32-byte id in an `HttpOnly`, `SameSite=Strict` cookie, valid
  for 8 hours, kept in memory, replaced at every sign-in, and over the moment the approver is
  disabled). Pages rendered on the server list the calls that wait for a decision (oldest
  first, reloading every 5 seconds), show one approval with its redacted arguments and
  buttons to approve or deny with a note, the last 200 decisions, and the audit trail
  filtered by tool, actor and decision. A JSON API does the same: `GET /healthz`,
  `POST /api/login`, `POST /api/logout`, `GET /api/approvals`, `GET /api/approvals/:id`,
  `POST /api/approvals/:id/approve`, `POST /api/approvals/:id/deny` and `GET /api/audit`,
  with `401`, `403`, `404`, `405`, `409`, `413` and `422` as fixed answers that never repeat
  anything of the request. A decision made there is checked and recorded exactly like one
  made with `chaperone approvals`, wakes a gateway that is holding the call, and writes an
  `approval_decision` event whose source is `ui`. Every recorded value is escaped on the way
  into a page, and values with characters that cannot be seen are shown as JSON strings. The
  pages hold no inline script or style and load nothing from elsewhere. Approvals that ran
  out are recorded as expired at start and every 30 seconds. The interface listens on
  `127.0.0.1` by default and refuses any address beyond this machine without
  `--i-understand-no-tls`. Like `run`, it never migrates the database and exits with 78 on a
  schema at another version.
- Protection of the web interface against other web pages and against guessing. Every `POST`
  to its API must carry an `X-Chaperone-CSRF` header with the value tied to the session
  (`sign-in` on the request that signs in), or it is answered `403`; the pages carry the
  value and `POST /api/login` returns it. A `POST` whose `Origin` is not the address it was
  sent to or the one of `approval.notify.ui_base_url` is answered `403`, and a request whose
  `Host` is not an IP address, `localhost` or the host name of that setting is answered
  `421`. Every answer carries
  `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
  `Cache-Control: no-store`. An address may try to sign in five times a minute; the sixth
  attempt is answered `429` with `Retry-After`.
- Notification of approvers. With `approval.notify.webhook_url` set, the gateway posts to
  that webhook once for every approval it creates, after the approval and its
  `approval_requested` event are on record and without the call waiting for it: a webhook
  that is slow, fails or is gone is a warning in the log and changes nothing else. The
  `slack` format sends one line of text with the tool, the upstream, the actor, the rule and
  the link to the approval's page (`approval.notify.ui_base_url` plus `/approvals/<id>`),
  each value written as code with everything Slack acts on escaped; the `json` format sends
  the fields. The arguments are sent only with `approval.notify.include_args`, and then as
  they were redacted. A notification is never retried, a redirection is never followed, and
  the address of the webhook is never logged.
- Attack suite: 18 more cases about the approval flow (202 cases in all), on the people who
  decide and on the web interface: self-approval on the command line and on the web, an
  approver the rule does not name, a disabled approver's token and open session, guessed
  approval ids, an approval decided after its call was withdrawn or approved and denied at
  once, a thousand calls that each ask for an approval, arguments that imitate the interface,
  hide or reverse text, carry markup or hold secrets, a forged request from another site, a
  token used without a session or guessed at the sign-in, a planted session id, and the
  content of a notification. The cases start the compiled `chaperone ui` and talk to it over
  HTTP. One is a known gap, listed in `docs/limitations.md`: arguments too long to keep whole
  are shown to the reviewer as a marker under a notice, and can still be approved. The case
  about a tool name of junk now also reads the audit page of the web interface.
- Threat model (`docs/threat-model.md`): what is protected, where the trust boundaries are,
  the eight kinds of attacker with what stands in the way of each and where it stops, what
  leaves the gateway, and the rules the gateway holds itself to, with the cases of the attack
  suite that show each one.
- Attack suite: 24 more cases (226 in all). Resources: ten thousand messages in a burst, a
  thousand calls waiting for approval at once, input built to make a pattern backtrack,
  arguments nested half a million levels deep, an upstream that never answers, a hundred
  thousand unanswered requests, two hundred gateways opened and closed, a policy file
  rewritten in a loop. Configuration and environment: a policy file replaced, emptied or
  deleted under a running gateway, a start without a policy or with a default other than
  `deny`, the gateway's variables kept from the upstream, shell syntax in the upstream's
  command line and in configuration values, policy files of recursive aliases or of 50 MiB,
  reserved rule ids, and secrets kept out of startup errors. Content: four known gaps about
  what an upstream sends (instructions in a tool result or description, a tool definition
  that changes, a notification worded like the gateway), listed in `docs/limitations.md`.
- End-to-end property test: the whole gateway runs in one process (proxy, enforcer, audit trail
  and approval gate over the in-memory store) and is fed arbitrary bytes, cut anywhere, while the
  policy changes under it and the audit store fails now and then. Whatever the client writes,
  every line the upstream receives that any reader could take for a tool call is a call the
  policy in force allows or one a reviewer approved, used once, written back from what was
  evaluated and on record before it left.
- Benchmarks (`npm run test:perf`) and `docs/performance.md`: the time the compiled gateway
  adds to a relayed message and to an allowed tool call (audit trail in memory and in
  PostgreSQL), calls per second through one gateway and audit events per second with four,
  the memory of the process at rest and over 100,000 calls, the time to start, `audit verify`
  on a trail of a million events, and policy evaluation, redaction and canonical JSON on
  large inputs. The document gives the numbers, the machine and the method, and says which
  targets were missed.
- Three more workflows: a dependency audit on every push and every day (`npm audit` at high
  severity and `npm run audit:licenses`, which reads `package-lock.json` and fails on a
  license that is not on its list of permissive ones); the benchmarks every week and on
  demand, with the results published as an artifact; and mutation tests
  (`npm run test:mutation`, Stryker) of the policy evaluator, the operators, the path
  resolver and the approval rules every week and on demand, failing below a score of 80. A
  weekly run of the unit and property tests on Windows, which is not a supported platform,
  fails nothing. A test keeps every workflow to pinned actions, a read-only token, no secret
  and a time limit per job.
- The README publishes the results of the security suite by category (cases, blocked, held
  for approval, controls and known gaps), and the known limitations gain sections on
  performance and on platforms. Tests keep both to the suite: at least 200 cases, the
  README's table equal to the report's, every known gap in the table of
  `docs/limitations.md` and nothing else there, every accepted false positive a case that is
  in fact stopped, and every link a file and a heading that exist.
- A demo that runs with one command (`examples/demo`, Docker Compose): a made-up shop
  database, an MCP server that runs SQL on it, the gateway in front of that server, the web
  interface and an agent that plays a script. A read goes through, a `DELETE` is held until
  a reviewer approves it on the web interface, a `DROP TABLE` is denied, and
  `chaperone audit verify` confirms the trail. The script checks every step against the
  gateway's answer and against the database and exits with 0 only when all of them held;
  with `--manual` it waits for a person to decide in a browser. A workflow plays the demo
  with Docker Compose on every push and pull request.
- End-to-end tests of whole sessions against a real PostgreSQL, with the official SDK client
  and server of each protocol era: after a session with every kind of outcome (allowed,
  failed in the tool, denied by a rule, denied by default, held, approved and used, denied)
  `chaperone audit verify` passes, and fails when anchored to another hash; two gateways at
  once on one database, one in each era, write one intact trail, and an approval given to
  one actor lets nothing through for the other; a thousand allowed calls in a row, 64 KiB
  each way, are all answered and all recorded by a gateway whose heap is capped below what
  they carry; a tool result with structured content and one with a mebibyte of binary
  content in base64 reach the client as the server made them.
- An end-to-end test of the package itself: `npm pack`, `npm install` of the tarball in an
  empty directory, and from there `npx mcp-chaperone --help`, `validate`, `db migrate`, a
  session between an SDK client and server, and `audit verify`. It checks that the tarball
  holds the built gateway, its migrations and nothing from the source tree, and that the
  installation works without any development dependency.
- Documentation for a first version. The README is one page: what the gateway is, a quick
  start, how it works, a commented policy, approval and audit in a paragraph each, the
  results of the security suite, what the project does not do and when to use something
  else, compatibility, and a self-assessed table of how it relates to the OWASP MCP Top 10.
  The reference material it used to carry is in four documents: `docs/policy-reference.md`
  (the policy file, every operator and normalizer, advice on writing rules that hold, the
  list of tools, reload, `policy lint` and `policy test`), `docs/configuration.md` (a file
  with every setting at its default, what is redacted, the database, notifications),
  `docs/commands.md` (every command and exit code, the web interface and its API) and
  `docs/tool-calls.md` (every answer a client can get, approvals, the audit trail).
  `docs/roadmap.md` says what comes next and what is not planned, and `test/security/README.md`
  describes what the attack cases send.
- Example policies in `examples/policies`: `postgres-readonly.yaml` and
  `filesystem-sandbox.yaml`, which are the reference policies of the security suite byte for
  byte, and `github.yaml`, which goes by tool names and was not tried against a real server.
- Tests that hold the documents to the code: every link between documents leads to a file
  and a heading that exist; the configuration reference shows exactly the settings the
  schema takes, each at its default; the command reference names every command and every
  option the executable has; the policy reference names every operator, normalizer and lint
  warning and shows only policies that load; the README's quick start, commented policy,
  compatibility table and list of documents are checked against the repository; each of the
  eight decision records has its four parts.
- Release workflow: pushing a tag `v<version>` checks that the tag, `package.json`,
  `package-lock.json`, `src/version.ts` and the changelog agree (`node scripts/release.ts
<tag>`), runs every test and the attack suite on the tagged commit, publishes the package
  to npm with a provenance statement and creates the GitHub release with the changelog
  section of the version as its notes. The package is no longer marked private, and the
  README's quick start installs it from npm.

### Changed

- `SECURITY.md` asks reporters to read the known limitations and the threat model first:
  what they list is documented behavior, and anything that contradicts them is a
  vulnerability. `CONTRIBUTING.md` carries the table of scripts and of workflows that was in
  the README, and says how the documents are kept true.
- `approval.notify.webhook_url` and `approval.notify.ui_base_url` are checked when the
  configuration is loaded: both must be `http` or `https` addresses, the second without a
  query or a fragment. Before, any text that was not empty was accepted.

### Fixed

- The reference policy `postgres-readonly.yaml` denied every `INSERT`, because the word `INTO`
  was on its list of side effects; it is now only denied in a statement that starts with
  `SELECT`, and an `INSERT` goes to approval like the other writes. The policy also denies
  the whole `dblink`, `lo_` and `pg_sleep` families rather than single names (`dblink_exec`
  was allowed), and Unicode-escaped identifiers (`U&"..."`), which could name a denied
  function without spelling it.

- A `tools/call` request that carried a member named almost like `params`, `name` or
  `arguments` (`Params`, `NAME`, a zero-width space in the name) next to the real one was
  forwarded with both when the policy allowed the real one. A server whose JSON parser matches
  member names without regard to case, as Go's `encoding/json` does, could then run the tool
  or the arguments the policy never evaluated. Such a request is now refused: `-32602` for a
  look-alike inside `params`, `-32600` for one at the top of the request.
- A method name or a member name with more than 30 combining marks in a row is no longer
  normalized before it is compared with `tools/call` and with the envelope keys: Unicode
  normalization of such a run takes time that grows with its square, and a client could have
  kept the gateway busy with one line. Such a name is treated as a disguise and refused.
- The executable exits quietly when its output pipe is closed instead of printing a stack trace.
- The gateway no longer hangs when the client stops reading its output without closing it.
  Once the gateway is shutting down, or the upstream is gone, a client that takes nothing for
  the shutdown grace period (`upstream.shutdown_grace_ms`) is treated as gone: the output still
  owed to it, including the `-32603` answers to pending tool calls, is discarded, a warning is
  logged, and the gateway exits. Before that, the gateway waited for the client indefinitely
  and did not exit even on `SIGTERM`. While the gateway is relaying normally nothing changes:
  a client that stops reading still holds the upstream back for as long as it likes. The
  executable also bounds its final flush of stdout and stderr to two seconds.

[Unreleased]: https://github.com/rodrigosuleiman/mcp-chaperone/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rodrigosuleiman/mcp-chaperone/releases/tag/v0.1.0
