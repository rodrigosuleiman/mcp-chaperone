# Security suite

A suite of attacks against the gateway itself. Each case is a YAML file under `cases/` that
names the attack and what must happen to it; `npm run test:security` runs every case against
the compiled gateway and writes [docs/security-report.md](../../docs/security-report.md), with
one row per case. The numbers are in the [README](../../README.md#security-suite), the attacks
that work are in [Known limitations](../../docs/limitations.md#known-gaps), and how to write a
case is in [CONTRIBUTING.md](../../CONTRIBUTING.md#attack-cases).

Results of this project's own test suite against its own reference policies. Not an
independent audit.

## What the cases send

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

## The reference policies

The reference policies the cases run against are in `test/security/policies`:
`generic-allowlist.yaml` (a closed list of read-only tools), `postgres-readonly.yaml` (plain
`SELECT` allowed, data changes held for approval, everything else denied),
`filesystem-sandbox.yaml` (reading allowed under `/workspace`, writing there held for approval,
everything else denied), `filesystem-sandbox-nfkc.yaml` (the same for a server that normalizes
Unicode in paths) and `argument-shapes.yaml` (conditions on a number and on the elements of a
list). They match patterns and are examples, not guarantees.

`postgres-readonly.yaml` and `filesystem-sandbox.yaml` are also published, byte for byte, as
[examples](../../examples/policies/README.md).

## Running it

The audit and approval cases run against a real PostgreSQL, and the ones about the web
interface start a `chaperone ui` of their own on a free port of `127.0.0.1`:
`npm run test:security` needs `CHAPERONE_TEST_DATABASE_URL`, like the integration tests, and a
case that cannot reach a database counts as failed, never as skipped.
