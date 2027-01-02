# Commands

Every command of the `chaperone` executable (also installed as `mcp-chaperone`). All of them
but `policy lint` and `policy test` read the [configuration file](configuration.md), named by
`--config` or by the `CHAPERONE_CONFIG` environment variable.

| Command                                               | What it does                                                               |
| ----------------------------------------------------- | -------------------------------------------------------------------------- |
| `chaperone run [-- <command> [args...]]`              | runs the gateway on stdio in front of the MCP server                       |
| `chaperone validate [-- <command> [args...]]`         | checks the configuration and the policy file without starting anything     |
| `chaperone policy lint <file>`                        | warns about rules that are valid but probably not what was meant           |
| `chaperone policy test <file> --tool <name>`          | says what a policy decides about one call                                  |
| `chaperone db migrate`, `chaperone db status`         | brings the schema of the database up to date, or says which version it has |
| `chaperone audit tail`, `export`, `verify`, `head`    | reads, exports and verifies the audit trail                                |
| `chaperone approver add`, `list`, `disable`           | registers the people who may decide approvals                              |
| `chaperone approvals list`, `show`, `approve`, `deny` | lists the calls that wait for a person, and decides them                   |
| `chaperone ui`                                        | serves the web pages approvers decide on                                   |

`chaperone --help`, and `--help` after any command, prints its options. `chaperone --version`
prints the version.

Exit codes are the same everywhere:

| Code | Means                                                                                                                                                       |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0`  | done                                                                                                                                                        |
| `1`  | an error, or an answer that is "no": a trail that does not verify, a decision that was refused                                                              |
| `64` | wrong usage: an unknown option, a missing argument, a value that is not what the option takes                                                               |
| `78` | a configuration or policy file that is not valid, a database schema at another version, or a command that needs a database used with `store.driver: memory` |

When the MCP server exits by itself, `chaperone run` exits with the server's code.

## Running the gateway

`chaperone run` is what goes into the configuration of the MCP client, in place of the
command of the server. What it reads is in [Configuration](configuration.md#the-configuration-file),
and what it does with each call in [What the gateway does with a tool call](tool-calls.md).
`chaperone validate` reads the same files, reports every error with file, line and column,
and exits with 0 or 78; it starts nothing and opens no database.

The two `policy` commands are in the
[policy reference](policy-reference.md#checking-a-policy), and the two `db` commands under
[The database](configuration.md#the-database).

## Reading and verifying the trail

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

- **`audit tail`** prints the most recent events (10 without `-n` or `--lines`, at most 10,000): position,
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
[asks and waits](tool-calls.md#calls-that-require-approval), and an approver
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

## Deciding an approval

How approvers learn that a call waits is under
[Telling approvers](configuration.md#telling-approvers).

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
  [waiting](tool-calls.md#calls-that-require-approval), otherwise when the client
  [repeats the same call](tool-calls.md#the-same-call-again) within `approval.grant_ttl_seconds` (300 by
  default) of the decision. The command reads that time from its own configuration file, so
  give approvers the configuration the gateways use. A denial answers a waiting call with
  `A human reviewer denied this action`; a call repeated after a denial asks again.
- **`--note`** keeps up to 1,000 characters with the decision. It is shown by
  `approvals show` and recorded in the audit trail.
- **Every decision is an `approval_decision` event** in the [audit trail](tool-calls.md#the-audit-trail):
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
  they are kept: [redacted](tool-calls.md#the-audit-trail), and cut when they were long. `--json` prints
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

What holds:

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

What it does not do is in [docs/limitations.md](limitations.md#the-web-interface): no
TLS, a token as the only credential, and what the limit on sign-in attempts and the header
checks cannot see behind a proxy.
