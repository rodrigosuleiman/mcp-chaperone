# Configuration

One YAML file configures `chaperone run`, `chaperone ui` and the commands that read the
database. The rules about tool calls are in a second file, the policy, which has a
[reference of its own](policy-reference.md).

## The configuration file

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
  the [audit trail](tool-calls.md#the-audit-trail) keeps of a call's arguments.
- The upstream is started directly, never through a shell. It inherits the gateway's
  environment without the variables whose name starts with `CHAPERONE_`, so the gateway's own
  credentials do not reach it.
- Exit codes: `0` ok, `1` error, `64` wrong usage, `78` configuration or policy error. When the
  upstream exits by itself, `run` exits with the upstream's code.
- Shutting down never depends on the client. A client that stops reading the gateway's output
  holds the upstream back while the gateway is relaying, but once the gateway is shutting down
  or the upstream is gone, output the client leaves unread for `upstream.shutdown_grace_ms` is
  discarded and the gateway exits.

## Every setting

A file with every setting there is, each at its default where it has one. Only `version`,
`upstream.name`, `policy.path` and `actor.id` have to be there, plus `store.url` with the
`postgres` driver and a command for the upstream, here or after `--` on the command line.

```yaml
version: 1 # always 1

upstream:
  name: postgres # required; 1 to 64 characters from a-z, 0-9 and -
  command: npx # the program to start, unless one is given after -- on the command line
  args: []
  env: {} # variables added to the environment of the upstream
  cwd: . # where the upstream is started, relative to this file; the gateway's own without it
  start_timeout_ms: 10000 # how long the program has to start
  shutdown_grace_ms: 3000 # how long each stage of ending the upstream waits

policy:
  path: ./policy.yaml # required; relative to this file
  watch: true # read the policy again when it changes

actor:
  id: ${CHAPERONE_ACTOR} # required; on whose behalf this gateway runs

store:
  driver: postgres # or memory
  url: ${CHAPERONE_DATABASE_URL} # required with postgres

approval:
  wait_seconds: 45 # how long a call is held for a decision; 0 to 86400
  ttl_seconds: 900 # how long an approval can be decided; at most 31622400
  grant_ttl_seconds: 300 # how long an approved call may still be forwarded; at most 31622400
  forbid_self_approval: true # an approver may not approve a call made in its own name
  max_pending: 50 # pending approvals one actor may have
  notify: # without this section nobody is told; see "Telling approvers"
    webhook_url: ${CHAPERONE_WEBHOOK_URL} # no default: without it nobody is told
    format: slack # or json
    ui_base_url: http://127.0.0.1:8787
    include_args: false
    timeout_ms: 3000

audit:
  on_failure: deny # or allow
  hash_chain: true # has no effect: events are always chained
  max_arg_bytes: 8192 # at least 19
  redact_keys: [] # patterns, added to the built-in ones
  redact_values: default # or off, or a list of patterns that replaces the built-in ones

limits:
  max_message_bytes: 4194304 # the longest line taken from the client or from the upstream
  max_tool_name_length: 256 # in UTF-16 code units

logging:
  level: info # trace, debug, info, warn or error; logs are JSON lines on stderr
```

| Settings             | Described in                                                                                                                                       |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `upstream`, `policy` | [above](#the-configuration-file), and [Changing the policy while the gateway runs](policy-reference.md#changing-the-policy-while-the-gateway-runs) |
| `actor`              | [The same call again](tool-calls.md#the-same-call-again): approvals and grants belong to an actor                                                  |
| `store`              | [The database](#the-database)                                                                                                                      |
| `approval`           | [Calls that require approval](tool-calls.md#calls-that-require-approval) and [Deciding an approval](commands.md#deciding-an-approval)              |
| `approval.notify`    | [Telling approvers](#telling-approvers)                                                                                                            |
| `audit`              | [The audit trail](tool-calls.md#the-audit-trail) and [What is redacted](#what-is-redacted)                                                         |
| `limits`             | [What happens to a tool call](tool-calls.md#what-happens-to-a-tool-call)                                                                           |

`actor.id` is configuration, not a login: the gateway does not check who is behind it. It is
recorded with every event, it is part of what makes two calls [the same call](tool-calls.md#the-same-call-again),
and it is the name an approver must not share to approve a call.

### What is redacted

The arguments of a call are kept, in the audit trail and in an approval, only after redaction.

- **By key.** The value under a key is replaced by `"[REDACTED]"` when the key matches one
  of the built-in patterns or one of `audit.redact_keys`, without regard to case:
  `pass(word|wd)?`, `secret`, `token`, `api[_-]?key`, `authorization`, `cookie`, `credential`, `private[_-]?key`, `session[_-]?id`.
  A pattern is searched for **anywhere** in the name, so `token` also redacts `max_tokens`
  and `pass` also redacts `passenger`. Keys are compared after Unicode compatibility
  normalization and without invisible characters.
- **By value.** With `audit.redact_values: default`, each part of a string that looks like a
  JSON Web Token, `Bearer` followed by a token, an AWS access key id, a private key in PEM form
  (from its header to its footer) or the password of a URL (`://user:password@`) is replaced
  by `[REDACTED]`. A list of patterns replaces these; `off` looks inside no string.
- **By size.** What is left is cut to `audit.max_arg_bytes` of JSON, with a marker that says
  how much was cut.

Redaction is by pattern. A secret under an ordinary key and of no known form is recorded as
it is; more in the [known limitations](limitations.md#audit-trail).

## The database

The audit trail and the approvals are kept in PostgreSQL, the only store that keeps anything
([ADR-0006](adr/0006-postgresql-only-durable-store.md)). The gateway opens it and checks
its schema at startup, and writes the [audit trail](tool-calls.md#the-audit-trail) and the
[approvals](tool-calls.md#calls-that-require-approval) to it.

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
- Parameters written into the URL (`options`, `statement_timeout`, `application_name`)
  override what the gateway sets for its connections, its time limits among them. A database
  superuser, or the owner of the tables, can rewrite them: see the
  [known limitations](limitations.md#audit-trail).

With `store.driver: memory` there is no database: nothing survives the process, only the
10,000 most recent audit events are kept, and the `db`, `audit` and `approver` commands exit with 78. Every audit
event is written to stderr as one JSON line instead, whatever `logging.level` says. It is for
tests and for trying the gateway, not for running it.

## Telling approvers

Without anything else, approvers look for pending approvals with
`chaperone approvals list --status pending` or on the first page of
[the web interface](commands.md#the-web-interface), which reloads itself. With a webhook in the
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
  the name [the web interface answers to](commands.md#the-web-interface).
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
