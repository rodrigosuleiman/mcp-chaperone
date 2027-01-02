# What the gateway does with a tool call

How `chaperone run` treats each `tools/call` request from the moment it arrives: what is
forwarded and what the client is told, what happens while a call waits for a person, and what
is left on record. The rules that make the decision are in the
[policy reference](policy-reference.md); the settings named here are in
[Configuration](configuration.md), and the commands in [Commands](commands.md).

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
  [ADR-0003](adr/0003-forward-what-was-evaluated.md).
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
   ([protocol notes](protocol-notes.md#9-default-request-timeouts)), or the client gives up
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
  [ADR-0005](adr/0005-wait-then-defer-approval.md).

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
  ([ADR-0004](adr/0004-write-ahead-audit-with-hash-chain.md)). Each event's `hash` is
  the SHA-256 of the previous event's hash and of the event itself, and appends from every
  gateway process are serialized, so the trail is one chain. Reading it in order finds the
  first event that was changed, removed from the middle or the beginning, inserted or moved.
  It does **not** find events removed from the end, or a trail rewritten from some event on
  with every later hash computed again: both leave a chain that fits, and only a hash of the
  trail's last event noted outside the database gives them away. An event's position (`seq`)
  is not part of its hash, and positions may skip numbers.
- `audit.hash_chain: false` has no effect: events are always chained.
