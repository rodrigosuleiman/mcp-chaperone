# Threat model

Who the gateway defends against, what it defends, and where each defense stops. It describes
the code as it is now. The attacks named here by an id (`ATK-…`) are cases of the
[security suite](security-report.md), which runs them against the compiled gateway on every
push; what the suite shows not to hold is in [Known limitations](limitations.md), and this
page points there instead of repeating it.

The short version: the gateway protects the systems behind an MCP server from what a **model**
does, by mistake or because something it read manipulated it. It does not protect against the
person who runs the client, and it is one layer among the ones those systems should have
anyway.

## What is protected

1. **The systems behind the upstream**: the database, the files, the tickets, whatever the MCP
   server can change or read. The harm is a tool call that should not have run.
2. **The audit trail**: the record of what was decided and what ran. The harm is a record that
   was changed, removed or never written without anybody being able to tell.
3. **The right to approve**: the decision of a person other than the one, or the thing, that
   asked. The harm is an approval nobody with that right gave, or one that covers more than
   the call a reviewer looked at.

## Where the boundaries are

```
        model-controlled                 the gateway                 upstream-controlled
┌────────────┐  stdio   ┌──────────────────────────────────┐  stdio   ┌──────────────┐
│ MCP client │ ───────▶ │ chaperone run                    │ ───────▶ │ MCP server   │
│ (and the   │ ◀─────── │ policy, approval wait, audit     │ ◀─────── │ (child       │
│  model)    │          └───────┬──────────────────┬───────┘          │  process)    │
└────────────┘                  │ SQL              │ HTTP POST        └──────────────┘
                                ▼                  ▼
                        ┌──────────────┐    ┌──────────────┐
                        │ PostgreSQL   │    │ webhook      │
                        └──────▲───────┘    └──────────────┘
                               │ SQL
              ┌────────────────┴───────────────┐
              │ chaperone ui (HTTP, loopback)  │ ◀── approver's browser
              │ chaperone approvals / audit    │ ◀── approver's terminal
              └────────────────────────────────┘
```

Everything that crosses a boundary is treated as chosen by whoever is on the other side:

- **From the client**: every byte of every message. The tool name, the arguments, the request
  id, the method, and what the client says about itself (its name, its version, the protocol
  revision) are the model's to choose, or the client's on its behalf.
- **From the upstream**: every byte of every message, and everything it writes to its stderr.
- **From the database**: what the tables hold is believed. The database is inside the trust
  boundary for decisions (an approval is what the `approvals` table says it is) and outside it
  for the audit trail, which is built so that a change to it can be detected.
- **From the approver's browser**: every request to the web interface, with or without a
  session cookie, from the interface's own pages or from any other page the browser has open.
- **To the webhook**: what a notification carries leaves the gateway for good.

The processes do not talk to each other. A gateway, the web interface and the command line
meet only in the database.

## Who attacks, and what stands in the way

| Actor                                   | Example                                                                          | Treatment                                                                         |
| --------------------------------------- | -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| A model that was misled or is mistaken  | An instruction hidden in an e-mail makes the agent call `DELETE`                 | **In scope.** Policy, approval, audit.                                            |
| A model that tries to get around a rule | Other encodings, case, comments, repeated keys, names that look alike            | **In scope.** Normalizers, forwarding what was evaluated, deny by default.        |
| A model that tries to fool the reviewer | Arguments with markup, with text that reads like the interface, with secrets     | **In scope, with one known gap.** Escaping, a content security policy, redaction. |
| A malicious or compromised upstream     | Forged responses, poisoned tool descriptions                                     | **Partly.** Responses nobody asked for are dropped. Content is not inspected.     |
| The local user                          | Takes the gateway out of the client's configuration                              | **Out of scope** with the stdio transport.                                        |
| A dishonest approver                    | Approves a call made in its own name                                             | **Partly.** Self-approval is refused by name. A token is the only credential.     |
| The database administrator              | Changes or deletes audit events                                                  | **Detection only.** A hash chain; a removed tail needs a hash kept elsewhere.     |
| An attacker on the local network        | Reaches the web interface, or makes an approver's browser reach it on its behalf | **Mitigated by default.** Loopback only, sessions, request checks, a login limit. |

### A model that was misled or is mistaken

The model asks for a tool call it should not make. It does not know or care that a gateway is
there.

- **The policy decides, not the model and not the client.** Rules are evaluated in the order
  of the file, the first that matches wins, and a call no rule matches is denied
  ([ADR-0002](adr/0002-first-match-deny-by-default.md)). A condition that cannot be evaluated
  denies the call instead of being skipped.
- **A call a rule holds for approval waits for a person**, and is forwarded only once, only
  with the arguments that person was asked about (ATK-E-01 to ATK-E-09).
- **The decision is on record before anything is forwarded**
  ([ADR-0004](adr/0004-write-ahead-audit-with-hash-chain.md)). A call whose decision cannot be
  recorded is denied (ATK-F-16), and a gateway killed right after forwarding leaves the
  decision without a completion, which is the evidence that the call may have run (ATK-F-19).
- **What the model is told about a denial is fixed text.** It never repeats the tool name or
  the arguments, so a denial cannot be used to carry instructions back to the model (ATK-G-01
  to ATK-G-03).

Where it stops: the policy matches patterns. It does not understand SQL, shell or paths on a
disk, and it does not judge intent
([What the gateway is not](limitations.md#what-the-gateway-is-not),
[ADR-0007](adr/0007-patterns-instead-of-parsers.md)). A policy that allows too much allows
it. `chaperone policy lint` warns about the shapes of rule that usually do.

### A model that tries to get around a rule

The model, or whatever steers it, knows there is a policy and looks for a call that means one
thing to the policy and another to the server.

- **Spelling.** Case, spacing, Unicode look-alikes, invisible characters and escapes in a
  keyword are for the policy's normalizers (`lower`, `collapse_whitespace`, `nfkc`,
  `strip_sql_comments`, `path`, `url_decode`); what a normalizer does not fold does not match
  an `allow` rule and falls to the default (ATK-A-01 to ATK-A-07, ATK-A-22, ATK-A-23, and the
  SQL and path cases, ATK-B and ATK-C).
- **Two readings of one message.** The server receives the request as the gateway parsed and
  evaluated it, written out again, never the client's bytes
  ([ADR-0003](adr/0003-forward-what-was-evaluated.md)): a repeated key has one value (ATK-A-08,
  ATK-D-16, ATK-D-17). A message whose envelope repeats a key, or has a member that only reads
  like `method` or `params`, is never relayed (ATK-D-14, ATK-D-15, ATK-D-35, ATK-D-36).
- **Another way in.** A method that only looks like `tools/call`, a call sent as a
  notification, in a batch or as a task, and anything that is not one message per line is
  refused or dropped before the policy is asked (ATK-D-01 to ATK-D-07, ATK-D-18 to ATK-D-21,
  ATK-D-29). The client cannot answer for the upstream or claim an approval in a message of
  its own (ATK-D-24, ATK-D-32).
- **Shapes.** A value of another type, a missing argument, `__proto__` and `constructor` as
  keys, deep nesting and very long values make a condition false or the evaluation
  indeterminate, and both end in a denial (ATK-A-10 to ATK-A-16, ATK-A-20, ATK-A-21, ATK-A-24,
  ATK-A-25). Patterns run on an engine that takes time linear in the text, so an argument
  cannot be built to stall the gateway.
- **Exhaustion.** Lines, queues and tables that grow with input have limits of their own, and
  input without end does not grow the gateway's memory (ATK-H-01, ATK-H-03 to ATK-H-06,
  ATK-H-09, ATK-D-13, ATK-D-22).
- **Trying again.** A model told that a call is pending can send variations. Each one is a
  call of its own, evaluated like any other (ATK-E-29); an approval given for one statement
  covers no other, not even one with an extra space (ATK-E-02, ATK-E-04, ATK-E-05). At most
  `approval.max_pending` approvals of one actor wait at a time (ATK-E-17).

Where it stops: the [known gaps](limitations.md#known-gaps) of the reference policies, which
are what a pattern cannot see (a server that reads a statement differently from PostgreSQL, a
function with side effects, a symbolic link, an argument given twice under names that differ
only in case).

### A model that tries to fool the reviewer

When a call is held, a person reads it. Everything that person sees of the call was chosen by
the model: the tool name, the arguments and their names.

- **The call is shown as data.** Every recorded value is escaped on its way into a page, the
  arguments are shown as JSON text in one block under a line that says they are not
  instructions, and the pages carry no script or style of their own and load nothing from
  elsewhere, under a content security policy that would not run it anyway (ATK-E-19,
  ATK-E-21, ATK-D-31).
- **Nothing is hidden or reordered.** Control characters, direction marks and invisible
  characters are shown as escapes, on the pages and on the terminal (ATK-E-20, ATK-F-18).
- **Secrets are taken out before anything is kept.** The reviewer, the audit trail and the
  exports see the redacted arguments; no page and no answer of the API returns the original
  ones (ATK-E-28, ATK-F-10 to ATK-F-12).
- **The approval is for the call, not for the picture of it.** It is tied to a fingerprint of
  the server, the tool and the arguments as they were evaluated, for one actor, once.
- **Notifications carry no arguments** unless `approval.notify.include_args` says so, and the
  tool name in them is written so that it formats nothing and mentions nobody (ATK-E-30).

Where it stops:

- **A value too long to keep is not shown, and can be approved unseen** (ATK-E-18, a known
  gap). Arguments longer than `audit.max_arg_bytes` have their longest values replaced by a
  marker. The page says so above the arguments, and a reviewer who approves anyway approves
  the whole call. Bound the length of the arguments of held calls in the policy.
- **Redaction is by pattern.** A secret under an ordinary key and of no known form is shown
  and recorded (ATK-F-13, ATK-F-14).
- **Text that reads like an instruction is still text.** Escaping keeps "approved by admin"
  from being markup; it does not keep a reviewer from believing it.

### A malicious or compromised upstream

The MCP server is a program somebody else wrote, started by the gateway as a child process.

- **It is started from an argument vector, never through a shell,** with an environment from
  which every `CHAPERONE_` variable was removed: the credentials of the audit database, the
  webhook address and an approver's token do not reach it (ATK-I-06, ATK-I-07).
- **It cannot answer what was not sent to it.** A response with the id of a call the gateway
  denied, holds for approval or has already answered is dropped (ATK-D-25 to ATK-D-27).
- **It cannot make the client run tools through the gateway** (ATK-D-28), flood it (ATK-H-02,
  ATK-H-08), exhaust it by never answering (ATK-H-07, ATK-H-11) or outlive it: it is ended in
  stages when the gateway stops.
- **Its stderr is relayed with a prefix and with control characters escaped.**

Where it stops: **nothing the upstream returns is inspected.** A tool result that carries
instructions for the model, a tool description written to mislead it, a tool that becomes
another one after a policy was written for its name, and a notification worded like a message
of the gateway all reach the client (ATK-G-04, ATK-G-05, ATK-G-06, ATK-G-07, known gaps).
`tools/list` is filtered by name only, as a convenience. The model the gateway protects is exposed to the server it is protected from;
what the gateway guarantees is that the calls that follow still go through the policy.

### The local user

With the stdio transport the client starts the gateway. Whoever controls the client's
configuration can replace the policy, point the gateway at another database or leave it out,
and whoever can read the gateway's environment has the database's credentials. **None of this
is defended.** The gateway is a control on the model, set up by the person who runs it.

What the gateway does hold to, because a mistake or a half-written file is not an attack by
the person who runs it: a policy that is not valid is never in force, at startup (ATK-I-04,
ATK-I-05, ATK-I-08, ATK-I-09, ATK-I-11) or when the file changes under a running gateway
(ATK-I-01 to ATK-I-03, ATK-H-12); nothing in the configuration is executed (ATK-I-10); and
what a gateway says when it cannot start names the setting, never a secret (ATK-I-12).

### A dishonest approver

Somebody with the right to approve uses it for a call of their own, or somebody without it
tries to get it.

- **An approver may not approve a call made in its own name,** on the web or on the command
  line (ATK-E-10, ATK-E-11), unless `approval.forbid_self_approval` is turned off.
- **A rule can name who may decide**, and nobody else can (ATK-E-12).
- **A disabled approver decides nothing**, and a session opened before ends with it
  (ATK-E-13).
- **One decision per approval.** Approving and denying at once gives one outcome, and an
  approval that was cancelled, decided or ran out cannot be decided (ATK-E-15, ATK-E-16).
  Approval ids are random, and a guess is answered the same whatever it is (ATK-E-14).
- **Every decision is an event of the audit trail** that names the approver.

Where it stops ([Approvers](limitations.md#approvers), [Approvals](limitations.md#approvals),
[Deciding approvals](limitations.md#deciding-approvals)):

- **The token is the whole identity.** There is no password, second factor or single sign-on.
  Whoever holds a token is that approver.
- **Self-approval is a comparison of names.** The actor is a setting of the gateway, not an
  authenticated identity: a person who is both can run the gateway under another name.
- **Whoever can write to the database can make an approver or an approval.** Registering an
  approver is not in the audit trail.

### The database administrator

Somebody who can change the tables changes the record of what happened.

- **`audit_events` is insert-only for the gateway's own connection** (ATK-F-07).
- **Every event carries a hash of itself and of the event before it.** With the trigger
  disabled, an event that was changed, removed from the middle, inserted or moved breaks the
  chain, and `chaperone audit verify` says where (ATK-F-01 to ATK-F-04).
- **A hash kept outside the database closes the rest.** `chaperone audit head` prints it, and
  `audit verify --expect-head` finds a trail that was shortened or rewritten from some event
  on (ATK-F-21, ATK-F-22).

Where it stops: this is detection, not prevention, and without that hash a removed or
rewritten tail is not detected (ATK-F-05, ATK-F-06, known gaps). The approvals and the
approvers are ordinary tables: somebody who can write to them can approve
([Audit trail](limitations.md#audit-trail)).

### An attacker on the local network, or in the approver's browser

The web interface is the one process that listens on a port.

- **It listens on `127.0.0.1` unless told otherwise,** and refuses another address without
  `--i-understand-no-tls`.
- **Nothing but signing in works without a session**: a token in a body, a header or the
  address is not one (ATK-E-23). A session is a random id in an `HttpOnly`,
  `SameSite=Strict` cookie, new at every sign-in (ATK-E-25).
- **Another site cannot act for a signed-in approver.** Every request that changes something
  must carry a value tied to the session that only the interface's own pages hold, and must
  not come from another origin (ATK-E-22). A request under a host name the server does not
  answer to is refused, which is what stands against DNS rebinding.
- **Guessing a token gets five tries a minute from one address** (ATK-E-24), at 32 random
  bytes.

Where it stops ([The web interface](limitations.md#the-web-interface)): there is no TLS, so
on any address but the loopback one, tokens and sessions cross the network in the clear
unless something in front encrypts them. Behind a proxy, the address that is counted is the
proxy's, and the `Host` and `Origin` the server checks are the ones the proxy passes on.
Anybody on the same machine can reach the port; what they find is the sign-in.

## What leaves the gateway

| To                   | What                                                                                                | When                                          |
| -------------------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------- |
| The upstream         | The calls the policy allowed or a person approved, as they were evaluated                           | Always                                        |
| The client           | The upstream's answers; for a denial, fixed text with a rule id, a rule's message or an approval id | Always                                        |
| The database         | Decisions, outcomes, redacted arguments, fingerprints, what the client said about itself            | With the `postgres` store                     |
| The gateway's stderr | The log, without arguments; with the `memory` store, the audit events                               | Always                                        |
| The webhook          | The actor, the upstream, the tool, the rule and the link to the approval                            | With `approval.notify.webhook_url`            |
| The webhook          | The redacted arguments                                                                              | Only with `approval.notify.include_args`      |
| The approver         | The redacted arguments and everything recorded about the call                                       | To whoever holds a token and reaches the port |

The address of the webhook is a credential: whoever has it can post to it, and whoever
receives what is posted learns which tools an actor calls and where the web interface is
([Notifications](limitations.md#notifications)). The result of a tool is relayed to the
client and never recorded; only its size is.

## What the gateway holds itself to

1. **No path forwards a tool call without a decision to allow it, or an approval that was
   used for it, and without that decision on record.** The one exception is asked for in the
   configuration: `audit.on_failure: allow`. Besides the cases of the suite, a property test
   (`test/property/gateway.property.test.ts`) feeds the whole gateway generated bytes, with
   changes of the policy, repeated calls and failures of the audit store in between, and
   checks every line the upstream receives against the policy.
2. **No error ends in a call being forwarded.** An evaluation that fails denies the call. An
   exception nobody handled ends the gateway, and the upstream with it.
3. **Input is never used as code or as a name of something.** Arguments are looked up as own
   properties only, every SQL statement takes its values as parameters, every value a page
   shows is escaped, and nothing a client sends becomes part of a command line or a file path.
4. **The upstream is started without a shell.**
5. **The gateway's own secrets do not reach the upstream.**
6. **The build is checked.** Continuous integration runs the tests, the coverage gates and
   the security suite on every push, with every GitHub action pinned to a commit, a token
   that can only read and no secret. The dependencies are audited on every push and every
   day: a published advisory of high or critical severity, or a license that is not on the
   list, fails the run. A version is published by a workflow that starts from its tag,
   runs all of the above on the tagged commit first, and publishes to npm with a provenance
   statement that ties the package to that commit and that run (`npm audit signatures`
   checks it); only the step that publishes can read the npm token.

## Not covered

- What a tool returns, and what a tool says about itself.
- Prompt injection as such: the gateway limits what an injected instruction can do, not
  whether the model follows it.
- The user who runs the client, and anybody with that user's access to the machine.
- Authentication of the actor. `actor.id` is a setting.
- Transports other than stdio, and several upstreams behind one gateway.
- Availability against whoever can stop the database: calls that need a record or an
  approval are denied while it is away, which is the intended failure.

To report something this page gets wrong, see [SECURITY.md](../SECURITY.md).
