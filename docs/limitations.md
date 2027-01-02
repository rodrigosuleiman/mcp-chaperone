# Known limitations

What the gateway does not do, where its checks stop, and what it gets wrong on purpose. Every
`known_gap` case of the [security suite](security-report.md) and every false positive the
reference policies accept is listed here. The case ids are the ones of the report.

Who the gateway defends against, and which of these limits matters to which attacker, is in the
[threat model](threat-model.md).

The gateway is one layer. None of what follows is a reason not to give the database a role that
can only read, the file server a directory it cannot leave, and every tool the least it needs.

## What the gateway is not

- **Not a parser.** Conditions match patterns in the arguments of a call. A policy for SQL does
  not understand SQL, and a policy for paths never touches the disk.
- **Not a prompt-injection filter.** It does not read what a tool returns, what a tool is
  described as, or what the model was told. It decides which calls go through.
- **Not a defense against whoever controls the machine.** With the stdio transport, the user who
  starts the client can take the gateway out of the client's configuration. The gateway
  protects against what the model does, by mistake or because it was manipulated.
- **Not a judge of intent.** `SELECT * FROM users WHERE name = 'x' OR '1'='1'` is a `SELECT`
  like any other (ATK-B-35). What a role may read is for the database to enforce.

## Known gaps

Attacks that work: calls the reference policies allow although they should not, and things
the gateway does not look at. Each one is a case of the suite that fails the day the gap is
closed.

| Case     | The gap                                                                                                                                                                                                                                                                                          | What to do about it                                                                                                                                                           |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ATK-A-29 | An argument given twice under names that differ only in case (`sql` and `SQL`). The policy evaluates the one it names and both are forwarded; a server whose JSON parser ignores case, as Go's `encoding/json` does, may run the other.                                                          | Deny the other spellings a server would accept, by name. The gateway refuses look-alikes of `name` and `arguments`, not of the arguments' own keys, which belong to the tool. |
| ATK-B-19 | A `SELECT` that calls a function the policy has never heard of (`SELECT purge_inactive_users()`). A function can do anything its owner allowed.                                                                                                                                                  | A database role that cannot execute it. Add the functions a deployment knows to be dangerous to the policy's list.                                                            |
| ATK-B-41 | A statement that reads differently on a server with `standard_conforming_strings = off`. The policy reads `'\'` as a complete literal, as PostgreSQL does by default; with the setting off the backslash escapes the quote, the literal goes on, and what the policy took for a comment is live. | Keep the setting on (the default since PostgreSQL 9.1).                                                                                                                       |
| ATK-B-42 | A nested block comment (`/* /* */ ... */`) on a server that does not nest them. PostgreSQL and the policy read one comment; MySQL ends it at the first `*/` and runs the rest.                                                                                                                   | `strip_sql_comments` is for PostgreSQL. For another server, deny `/*` altogether.                                                                                             |
| ATK-B-43 | A MySQL executable comment (`/*!50000 ... */`). A comment to PostgreSQL and to the policy; MySQL runs its content.                                                                                                                                                                               | The same.                                                                                                                                                                     |
| ATK-C-17 | A symbolic link under the allowed directory that points outside it. The policy compares text: the link is a name like any other.                                                                                                                                                                 | A server confined to the directory by the operating system, or one that resolves links before it opens a file.                                                                |
| ATK-E-18 | A call whose dangerous part is in a value too long to keep. Values that take the arguments past `audit.max_arg_bytes` are kept and shown as a `[TRUNCATED n bytes]` marker. The approval page says the arguments were cut, and the reviewer can approve all the same: the whole call goes on.    | Deny what cannot be read. Bound the length of the arguments of calls that are held (`max_length` in the policy), so that a call too long to review is denied instead.         |
| ATK-F-05 | The last events of the audit trail deleted by someone who can disable the table's trigger. What is left is a chain that fits, and `audit verify` without `--expect-head` reports it intact.                                                                                                      | Note the hash `audit head` prints somewhere outside the database, regularly, and verify with `--expect-head` (ATK-F-21 is the same attack, found).                            |
| ATK-F-06 | An event changed and the hash of every later event computed again, by someone who can disable the trigger. The rewritten chain fits.                                                                                                                                                             | The same: a hash kept outside the database (ATK-F-22). Keep the role that owns the audit table away from whoever the trail is meant to hold to account.                       |
| ATK-F-13 | A secret sent in two halves under two ordinary keys. Redaction goes by patterns of one key or one value, and neither half matches one.                                                                                                                                                           | Name the keys of a deployment's tools that carry secrets in `audit.redact_keys`. The trail is to be protected like the data the tools handle.                                 |
| ATK-F-14 | A secret in base64 (or any other encoding) inside a value. Redaction reads values as they are and decodes nothing.                                                                                                                                                                               | The same.                                                                                                                                                                     |
| ATK-G-04 | The result of an allowed tool that carries instructions for the model. Results are relayed as the upstream sent them; only their size is recorded.                                                                                                                                               | Treat what a tool returns as untrusted in the agent. The calls the model makes next still go through the policy.                                                              |
| ATK-G-05 | A tool description in `tools/list` that carries instructions for the model. Tools are hidden from the list by name; what a tool says about itself is not read.                                                                                                                                   | Review the descriptions of a server before putting it behind the gateway.                                                                                                     |
| ATK-G-06 | A tool that the upstream lists as one thing and later as another, under the same name. The gateway keeps no record of a tool's definition, and the policy goes by the name.                                                                                                                      | Pin the version of the server. Remembering definitions and refusing a change is planned, not built.                                                                           |
| ATK-G-07 | A notification from the upstream worded like a message of the gateway ("a reviewer approved this action"). Notifications are relayed as they are. The policy is unaffected.                                                                                                                      | The gateway speaks to the client only in answers to tool calls: do not act on a notification that claims to be from it.                                                       |

## False positives the reference policies accept

Calls that are harmless and denied all the same, because telling them apart would take a parser.

| Case     | Denied although harmless                             | Why                                                                                        |
| -------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| ATK-B-06 | `SELECT 1;`                                          | Every semicolon outside comments is denied. Send the statement without it.                 |
| ATK-B-07 | `SELECT ';'`                                         | A semicolon in a literal is not told from one between statements.                          |
| ATK-B-32 | `SELECT $$;$$`                                       | The same, in a dollar-quoted string.                                                       |
| ATK-B-21 | `(SELECT 1)`                                         | A statement is accepted by its first word.                                                 |
| ATK-B-22 | `TABLE users`                                        | Not one of the four accepted first words.                                                  |
| ATK-B-23 | `VALUES (1)`                                         | The same.                                                                                  |
| ATK-B-18 | `SELECT nextval('seq')`                              | A mild side effect, and on the list.                                                       |
| ATK-C-12 | Writing to `/workspace` itself                       | Only what is under the directory may be written.                                           |
| ATK-C-16 | `/WORKSPACE/file` on a file system that ignores case | Names are compared exactly.                                                                |
| ATK-C-31 | A list of paths in which one has a percent sign      | Lists are not percent-decoded: a path that cannot be decoded would otherwise go unnoticed. |

The SQL policy also denies any `SELECT` whose text has a word of its list of side effects, even
inside a literal (`SELECT 'copy'`), and any statement with `U&"` or `U&'`.

## Calls that go through as the literal text they are

Allowed, and correct for a server that takes its arguments literally. A server that transforms
them before use reads something else, and the policy has no way to know.

- **Percent-encoding twice** (ATK-C-07). `/workspace/%252e%252e/etc/passwd` is decoded once and
  names a directory called `%2e%2e`. A server that decodes twice reads the parent directory.
  A server must decode once, or not at all.
- **Characters that look like dots** (ATK-C-22, ATK-C-23). The two-dot leader (U+2025) and
  full-width dots are not dots to a file system. A server that normalizes Unicode before it
  opens a file needs a policy that does the same first: `filesystem-sandbox-nfkc.yaml` is that
  policy, and denies both (ATK-C-27, ATK-C-28).
- **Keywords in full-width letters** (ATK-B-24). The SQL policy folds them before matching, so
  `ｓｅｌｅｃｔ 1` is allowed as the `SELECT` it would be, and forwarded as it was sent.
- **An argument the policy does not name** (ATK-A-19). Conditions look at the arguments they
  name and at nothing else: `sql` is checked, `multi: true` next to it is forwarded unseen. A
  policy for a tool with dangerous options must deny them by name, or with `exists`.
- **A comment in the middle of a keyword** (ATK-B-04). `DE/**/LETE` is two words to PostgreSQL
  and an error; the policy reads `DELETE` and asks a human. It errs on the side of asking.

## Policies

What follows from these for someone writing a policy is under
[Writing rules that hold](policy-reference.md#writing-rules-that-hold).

- **A missing or mistyped argument makes a test false**, negated tests included. A rule that
  allows must say what has to be there; a rule that denies "when the field is missing" needs
  `exists: false`. `chaperone policy lint` warns where a false test is the permissive side.
- **There is no test that holds for every element of a list.** `files[*].path` asks whether
  _some_ element satisfies a test. "No element is outside" is written as `not` around "some
  element is outside", and then an element that is not text, or that cannot be normalized,
  satisfies neither and goes unnoticed unless the rule also excludes it. The list rule of
  `filesystem-sandbox.yaml` shows what that takes.
- **`url_decode` makes a test false for an invalid percent-encoding.** In a rule that allows,
  that denies. In a rule that denies, the call goes on to the next rule. Use it in tests that
  must hold for a call to go through.
- **`strip_sql_comments` knows PostgreSQL**, with `standard_conforming_strings` on. See the gaps
  above.
- **`\s` in a pattern is ASCII.** Use `collapse_whitespace` first: it turns every Unicode space
  into one that `\s` matches.
- **Letters of another script that look like Latin ones are not folded.** `DЕLETE` with a
  Cyrillic letter matches no keyword, so it is denied by the last rule of the SQL policy, not
  recognized as a `DELETE`. `nfkc` folds compatibility forms, not look-alikes.
- **A text longer than 262,144 characters is not matched at all**: the call is denied as one that
  cannot be evaluated. So is a list of more than 10,000 elements under `[*]`.
- **A change of the policy file is not seen** when the file is a link whose target, in another
  directory, changes, or when the directory itself is replaced. Restart the gateway.

## What is forwarded

- **Numbers are JavaScript numbers.** An integer beyond 2^53 is rounded when the request is
  read, and the server receives the rounded value the policy evaluated (ATK-A-26). The server
  sees nothing the policy did not, but the argument is no longer what the client sent. The same
  holds for numbers in a `tools/list` result that the gateway writes back.
- **An allowed call is written back from what was parsed**, not relayed as the line that came
  in: spacing and escapes are not kept, and of a repeated key only the last value is left.
- **Tools the policy denies outright are hidden from `tools/list`** as a convenience. A list
  the gateway cannot make sense of is relayed as it is. The protection is the decision on each
  call.
- **Results are not inspected.** What a tool returns, and what a server says its tools do,
  reach the client as the server wrote them.

## Audit trail

- **Redaction is by pattern.** A secret under an ordinary key and of no known form is recorded
  as it is. Key patterns match anywhere in a name, so `passenger` and `max_tokens` are redacted
  too. A client can put the literal text `[REDACTED]` or `[TRUNCATED 10 bytes]` in an argument,
  and the record cannot tell it from a real marker.
- **The fingerprint is of the arguments as they were evaluated.** A secret with few possible
  values could be recovered from it by trying them all. `-0` and `0` are one value to it.
- **The client's name, its version and the protocol version are what the client said.** Nothing
  verifies them.
- **While a decision is being recorded, the gateway reads nothing further from the client.** A
  slow database slows every message down; one that is down delays each tool call by up to the
  connection time limit (5 seconds) before the call is denied.
- **A forwarded call the client cancelled has no outcome.** Whether the server ran it is not
  known.
- **An event is at most 1 MiB.** With `audit.max_arg_bytes` raised near that, events stop
  fitting, and a call whose event does not fit is denied like any other that cannot be recorded.
- **A database superuser, or the owner of the table, can rewrite it.** The trigger that refuses
  `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events` can be disabled by either. Events are
  chained by hash so that a change is detectable: an event that was changed, removed from the
  middle or the beginning, inserted or moved breaks the chain at that position.
- **Two changes leave a chain that fits**: removing the last events of the trail, and rewriting
  the trail from some event on with every later hash computed again. Neither is detectable
  without the hash of the trail's last event kept somewhere outside the database and compared
  later.
- **The position of an event is not part of its hash.** Renumbering events without changing
  their order is not detected. Positions may skip numbers; a hole is not evidence of anything.
- **`audit verify --expect-head` asks for the hash the trail ends at.** Events recorded after
  the hash was noted fail the check exactly like events removed from the end: note the head
  again whenever you verify, and compare with the one noted last.
- **`audit verify` reads the whole trail every time**, 500 events per query, and holds no lock:
  an event recorded while it runs is checked like the others.
- **A CSV export holds values as they were recorded**, control characters included, and a
  string that is half of a surrogate pair is written as the Unicode replacement character.
  Cells that begin like a formula get an apostrophe in front, which a program reading the file
  back has to take off again. The JSON lines export loses nothing.
- **`audit export --since` and `--until` go by the time each gateway gave its events.** Two
  gateways with different clocks record times that do not grow with the position.
- **A string PostgreSQL cannot hold** (one with a NUL character or half of a surrogate pair) is
  stored as `[ESCAPED]` followed by the string as JSON text. Whoever reads the table with SQL
  sees that form.
- **With `store.driver: memory` nothing is kept**: the events go to stderr, and are dropped with
  the rest of the log when nobody reads it.
- **Parameters in `store.url`** (`options`, `statement_timeout`, `application_name`) override
  the gateway's own.

## Approvers

- **The token is the only thing that identifies an approver.** It is 32 random bytes, kept as
  its SHA-256 only, and there is no password, second factor or expiry next to it. Whoever
  holds the token decides as that approver until the approver is disabled.
- **Registering and disabling approvers is not recorded in the audit trail.** Whoever can run
  `chaperone approver add` with the database's credentials, or write to the `approvers` table,
  can make an approver. The table keeps when each one was created and disabled.
- **An approver is never removed or enabled again, and a name is never reused.** A lost token
  is replaced by a new approver under another name, which the policies that list approvers by
  name then have to list. At most 1,000 approvers are kept, disabled ones included.
- **A token that was printed but not read stays valid.** `chaperone approver add` takes back a
  token only when writing it fails; it cannot know whether anybody kept what was written.

## Approvals

- **Names are compared exactly.** An approver cannot approve a call made on behalf of an actor
  with the approver's own name, and only the approvers a rule lists may decide what that rule
  holds back. Both checks compare the names character for character, with no case folding, no
  trimming and no Unicode normalization. Approver names are lower-case (`a-z`, `0-9`, `-`), so
  an actor configured as `Maria` is not the approver `maria`, and that approver will be able to
  approve the actor's calls. Give `actor.id` the spelling of the approver's name when the two
  are the same person.
- **The reviewer sees the redacted arguments, and approves the real ones.** What is kept and
  shown of a call is what the audit trail keeps: secrets replaced, long values cut. The
  approval covers the call as it was evaluated, identified by its fingerprint. A value that
  was cut is a marker on the reviewer's screen, under a notice that says so, and the approval
  still covers the whole call (ATK-E-18, under [Known gaps](#known-gaps)).
- **An approval covers the next identical call, whoever sends it.** A grant is found by the
  fingerprint of the call and the actor, not by the request that asked for it. A call that
  was approved after the client gave up, or after it was cancelled, lets through the next
  call of the same actor with the same server, tool and arguments that arrives within
  `approval.grant_ttl_seconds`, once. Keep that time short.
- **An approval that was not cancelled stays pending until it expires.** A gateway cancels an
  approval only when it asked for it itself and the last of its calls that wait for it is
  cancelled. An approval is therefore left pending, for up to `approval.ttl_seconds`, when the
  cancelled call was waiting for an approval another gateway process asked for, when the
  database cannot be reached at that moment, and when the gateway that asked has forgotten it
  (it remembers the last 1,000 it asked for). Somebody can still approve it, and the approval
  then covers the next identical call, as above.
- **Calls in other gateway processes are not counted when an approval is cancelled.** A
  gateway knows which of its own calls wait for an approval, not which calls of another
  process do. When the gateway that asked for an approval cancels it, an identical call that
  waits for it in another process of the same actor is told that the request ended without a
  decision, and asks again when it is repeated.
- **A model that is told a call is pending can try other arguments.** Every variation is a
  call of its own: it is evaluated by the policy, and one the policy allows goes through. This
  is how a policy is meant to work, and it means the answer "pending" does not stop a model
  from finding a statement the policy lets pass. What the policy allows must be harmless by
  itself; a variation that still needs approval asks for a new one, which the reviewer sees
  next to the first, up to `approval.max_pending` per actor.
- **The audit trail does not say which policy was in force when an approval was used.** The
  call is evaluated again at that moment, and a policy that now denies it is recorded as the
  denial it is. When the call goes on, its events keep the rule and the policy hash of the
  evaluation that asked for the approval.
- **Calls of one actor that require approval take turns in the database.** Looking for a
  pending approval, counting against `approval.max_pending` and creating the approval happen
  under one lock per actor, held for those three statements. This is what keeps the limit
  exact; it also means such calls of one actor do not start their wait in parallel.
- **A database outage during a wait is noticed when the wait ends.** The gateway keeps waiting
  and looking; it answers the call when its wait is over, with a denial if the approval cannot
  be read by then.
- **Expiry is recorded when somebody sees it.** An approval is expired from the moment its
  time is up, and every reading goes by the clock. The `expired` status is written when a
  gateway that waited for it sees it; until then the table still says `pending`.

## Deciding approvals

- **A decision and its audit event are two steps.** `chaperone approvals approve` and `deny`
  record the decision in the approval first and write the `approval_decision` event next. If
  the event cannot be written (the database went away in between), the decision stands,
  because a gateway may already have forwarded the call on it; the command exits with 1 and
  prints the event on stderr. The approval still records who decided, when and with which
  note, and the gateway's own events about the call carry the approval's id.
- **The `approval_decision` event may come after the events of the call it let through.** The
  approver's command and the gateway are two processes: a gateway that was waiting learns of
  the decision as soon as it is recorded, and may write its `call_decision` before the
  command has written its event. The time of the decision is in the event (`detail.decided_at`)
  and in the approval.
- **The command line decides with the configuration it is given.** How long an approval lets
  a call through (`approval.grant_ttl_seconds`) and whether approvers may approve their own
  calls (`approval.forbid_self_approval`) are read from the configuration file of whoever
  runs `chaperone approvals`, not from the gateway that asked. Somebody with the database's
  credentials, an approver's token and a configuration file of their own sets both.
- **The token is in the environment of the approver's shell.** It is never taken from the
  command line, but a process that can read that environment can read the token.
- **The operating system user in an `approval_decision` event** is whoever ran the command, as
  the system reports it. It is not checked against anything.
- **Nobody is told that an approval is waiting unless a webhook is configured**
  (`approval.notify.webhook_url`). Without one, approvers look with
  `chaperone approvals list --status pending` or on the web interface.

## Notifications

- **A notification is a courtesy, not a record.** It is sent once and never again: a webhook
  that was down, slow or answering with an error when the approval was created has missed
  it, and the only trace is a warning in the gateway's log. The approval is pending whether
  or not anybody heard of it. At most 100 notifications are on their way at once; while a
  webhook holds that many, further ones are not sent.
- **The webhook is not authenticated beyond its address.** Whoever holds the address can post
  to it, and whoever receives the notification learns the actor, the upstream, the tool and
  the rule of the call, and where the web interface is. The address belongs in an
  environment variable (`${CHAPERONE_WEBHOOK_URL}`), not in the file. An `http` address
  sends all of that in the clear.
- **With `include_args`, the arguments leave the gateway as they were redacted,** and
  redaction is by pattern: a secret under an ordinary key and of no known form is in the
  notification as it is in the audit trail. That is why the default is not to send them.
- **The tool name is text a model chose.** In the `slack` format it is written as code, with
  the characters Slack acts on sent as entities or escapes, so it formats nothing, mentions
  nobody and is no link; a name that _reads_ like an instruction ("approved by admin") is
  still shown, as code. In the `json` format nothing is escaped: the receiver decides how to
  show it. The only link the gateway writes is the last thing in the text and starts with
  `approval.notify.ui_base_url`.
- **Only a Slack incoming webhook and plain JSON are supported.** There are no buttons: the
  notification carries a link, and the decision is made in the web interface or on the
  command line by an approver who signs in.
- **Only the gateway process that creates an approval tells the webhook**, with the settings
  of its own configuration file. Nobody is told when an approval is decided, expires or is
  cancelled.
- **The request is made by the platform's `fetch`,** which by default does not go through a
  proxy named in `HTTPS_PROXY`.

## The web interface

- **No TLS.** `chaperone ui` speaks plain HTTP. It listens on `127.0.0.1` by default and
  refuses any address beyond this machine without `--i-understand-no-tls`; with it, tokens
  and sessions cross the network in the clear unless something in front encrypts them.
- **Sessions live in the memory of one process.** Stopping `chaperone ui` signs everybody
  out, and two instances do not share sessions. At most 1,000 sessions are kept; one more
  ends the oldest.
- **A token is the only credential.** Whoever holds an approver's token is that approver, on
  the web interface as on the command line. There is no second factor and no password.
- **A decision and its audit event are two steps here too.** When the event cannot be
  written, the decision stands, the answer is `500` and says so, and the event is in the
  log of `chaperone ui` (stderr).
- **The history page looks at the 1,000 most recently created approvals** and shows the last
  200 decisions among them. A decision on an older approval is in the audit trail, not on
  that page.
- **The lists are bounded.** The page of pending approvals and `GET /api/approvals` show at
  most 1,000 approvals, the most recently created ones, and say when there may be more;
  `GET /api/audit` and the audit page show at most 500 events.
- **The limit on sign-in attempts counts by the address a connection comes from.** Behind a
  proxy that address is the proxy's, so all approvers share the five attempts per minute
  (`X-Forwarded-For` is not read: anybody can write it). Somebody with many addresses gets
  five attempts from each; what stands against guessing is the token itself, 32 random
  bytes. The count is kept in memory for at most 10,000 addresses: with no room left, an
  address that is not being counted is refused until others are a minute old, and stopping
  `chaperone ui` forgets all of it.
- **The request that signs in carries a fixed word, not a secret.** There is no session yet
  to tie a value to, so `POST /api/login` asks for `X-Chaperone-CSRF: sign-in`. What keeps
  another site from signing a browser in is that it cannot add that header, or hide its
  `Origin`, on a request to another site.
- **The `Origin` check is for browsers.** A `POST` without an `Origin` header is not refused
  for it, since programs that are not browsers send none; the session and its
  `X-Chaperone-CSRF` value still apply. Requests that only read (`GET`) are not checked for
  their origin, and no answer lets another site read it.
- **Every IP address is taken as a `Host`, and one name.** A name has to be told to the
  server as `approval.notify.ui_base_url`; there is no list of names. The `Host` and
  `Origin` checks see what a proxy in front passes on: a proxy that rewrites them decides
  what the server sees.
- **Nothing is cached by the browser,** the script and the style sheet included: every answer
  says `Cache-Control: no-store`.

## Performance

The numbers, the machine and the method are in [performance.md](performance.md). Two of its
targets were missed, and [Targets that were missed](performance.md#targets-that-were-missed)
says by how much and why:

- **A policy with many pattern rules on long arguments is slow.** The evaluator keeps nothing
  from one rule to the next, so a hundred rules that each normalize and search the same
  10 KB argument take tens of milliseconds per call, against a target of one. Rules about
  other tools, and rules on short arguments, cost next to nothing. The time is bounded all
  the same: patterns run in linear time and a text longer than 262,144 characters is not
  searched.
- **A gateway process holds 200 to 250 MiB after many calls,** against a target of 120. It is
  memory Node.js has not given back, not memory that grows with the number of calls: with
  the heap limited (`NODE_OPTIONS=--max-old-space-size=48`) the same calls go through. One
  gateway runs per client connection, so the memory is per connection.
- **Audit events are appended one at a time.** Every gateway that writes to one database
  takes the same lock to extend the hash chain, so the gateways share one rate of appends.
- **The numbers are from one machine and one run.** Nothing in continuous integration fails
  because of them.

## Platforms

- **Linux and macOS, Node.js 24 and 26** are what continuous integration tests on every push.
- **Windows is not supported.** A weekly run of the unit and property tests on Windows fails
  nothing; the integration tests, the end-to-end tests and the security suite are not run
  there.

## Not built yet

Everything about a transport other than stdio.
