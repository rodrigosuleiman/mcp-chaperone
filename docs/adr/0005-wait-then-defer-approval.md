# ADR-0005: Approval by waiting, then deferring to a retry

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

A call that a policy holds back needs an answer from a person, and a person takes anywhere
from seconds to hours. The client, meanwhile, is a program with a request timeout. The
specification sets no number; both official SDK lines default to 60 seconds and do not extend
the timeout on progress unless the application opted in
([protocol notes, item 9](../protocol-notes.md#9-default-request-timeouts)). A request that
outlives the timeout is cancelled by the client, and the model is told that the tool failed.

The gateway is a message-level proxy in front of one server
([ADR-0001](0001-message-level-proxy.md)). It answers `tools/call` requests it does not
forward with a tool result that says why, in both protocol eras, and it must work with
clients it knows nothing about: whatever they implement of the newer parts of the protocol
is not something the gateway can count on.

Two more constraints come from what an approval is for. The reviewer must approve **one
call**, not a tool or a session: the next call with other arguments is another decision. And
the person who decides is not the person at the client: the point is a second pair of eyes,
on another screen, with their own credential ([ADR-0008](0008-one-connection-one-upstream.md)).

## Decision

**Wait first.** The gateway records a pending approval and holds the request open for
`wait_seconds` (45 by default, below the 60 seconds of the SDKs; a rule may set its own). If
the decision arrives in that time the call is forwarded or denied in the same request, and
the client sees nothing unusual: a slow tool call. A client that sent a progress token gets
a progress notification every 10 seconds, for the clients that do extend their timeout.

**Then defer.** When the wait runs out, the request is answered with a tool error in fixed
words: the action is still pending, do not change the arguments, retry the exact same call
after it has been approved. The approval stays open (`ttl_seconds`, 15 minutes by default).

**A retry finds the approval by what the call is.** An approval is tied to the fingerprint
of the call (a SHA-256 over the server's name, the tool and the arguments in canonical JSON)
and to the actor. Once it is approved it is a grant: the next call with that fingerprint and
actor, within `grant_ttl_seconds` of the decision, uses it. Using it is one conditional
statement in the database (`approved` becomes `consumed`), so one grant lets exactly one
call through, whichever gateway process it arrives at. Calls with the same fingerprint that
arrive while an approval is pending wait for that approval instead of asking again.

**The policy is asked again when the grant is used.** A call that is approved under a policy
that has since changed is evaluated under the policy in force: one that now denies it wins
over the approval.

The client needs no feature for any of this beyond calling a tool and reading a tool error.

## Alternatives considered

- **Hold the request until somebody decides, however long that takes.** The simplest thing
  to build and the one that fails in practice: the client cancels at its timeout, the model
  sees a failed tool and usually tries something else, and the approval that arrives later
  approves a call nobody is waiting for. Progress notifications do not fix it, because
  clients do not have to extend their timeout on progress and most do not by default.
- **Answer "pending" at once, never wait.** This is `wait_seconds: 0`, and it is allowed.
  As the default it would turn every approval into at least two calls and a model that has
  to be told to come back, even when the reviewer answers in ten seconds. Waiting first
  makes the common case invisible to the client.
- **Multi round-trip requests (MRTR)**, the mechanism of the `2026-07-28` revision in which a
  server answers `resultType: "input_required"` and the client repeats the call with
  `inputResponses`. It looks made for this and is not, for three reasons. It asks for input
  from **the client**, and the approver is deliberately somebody else. It exists only in the
  modern era, so the legacy era would need the other design anyway. And the gateway would
  have to speak as the server in an exchange the real server may be using itself
  (`requestState`, `inputResponses`), which means rewriting and tracking messages that
  [ADR-0001](0001-message-level-proxy.md) says are relayed untouched. It stays on the
  roadmap for clients that support it, as a way to tell the client "wait for approval"
  without a tool error.
- **Elicitation** (`elicitation/create`, a request from the server to the client's user).
  The same objection, more strongly: the question would be put to the user of the agent,
  who is the party the approval is meant to check, through a client UI the gateway does not
  control and many clients do not have. It is also a server-initiated request, which the
  modern era replaced.
- **A task handle** (the tasks extension): answer with a task and let the client poll. It
  matches the shape of the problem, but it is an extension the client has to declare, and a
  proxy that invents tasks has to answer `tasks/get` and `tasks/cancel` for them while
  relaying the server's own. Not in this version.
- **Tie the grant to the request id, or hand the client a ticket to present on retry.** A
  request id is chosen by the client and is new on every retry. A ticket would have to
  travel in the arguments or in `_meta`, through a model that may drop or alter it, and it
  would be a bearer credential in the model's hands. The fingerprint needs nothing from the
  client: the call itself is the ticket.
- **Approve a tool or a pattern for a while** ("allow DELETE for ten minutes"). That is a
  policy change, not an approval, and it is what the reviewer did not look at that would
  run. A rule in the policy file is the place for it.

## Consequences

- With the defaults, an approval given within 45 seconds costs the client nothing. One given
  later costs a retry, and depends on the model doing what the answer says: repeat the same
  call. A model that changes the arguments instead gets a new evaluation and, if the call is
  still held, a new approval; the reviewer then sees several requests. `max_pending` bounds
  how many one actor can have open.
- An approval covers the next identical call of the actor, whoever sends it and whenever it
  arrives within the grant. A call that was cancelled after it was approved leaves a grant
  behind. `grant_ttl_seconds` should be short, and it is documented as a limit.
- Identical calls are one approval. Two agents of one actor that ask for the same thing at
  the same time are asked about once, and one of them goes through.
- The fingerprint is over the arguments as they are forwarded, byte for byte after
  re-serialization: one more space in a string is another call. That is the safe direction,
  and it means a model that reformats its arguments between attempts asks again.
- The answer to a deferred call is an error result with fixed text. A client or a model
  cannot tell "pending" from "failed" except by reading it. Where MRTR or tasks are
  available, a later version can say it in the protocol's own terms.
- Waiting costs the gateway a timer per call and one listening connection per process, and
  the approval has to be durable while the request is not: this is why approvals need the
  PostgreSQL store ([ADR-0006](0006-postgresql-only-durable-store.md)) and are denied
  outright with the memory store.
