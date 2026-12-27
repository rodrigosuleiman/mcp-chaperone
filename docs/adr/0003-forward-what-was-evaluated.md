# ADR-0003: Forward what was evaluated

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

The gateway reads a `tools/call` request, decides on it, and, when the policy allows the call,
sends it to the server. Two programs therefore read the same request: the gateway, to decide,
and the server, to act. If they can be made to read it differently, the decision is about one
call and the action is another.

JSON leaves room for that. The same object may name a key twice, and parsers disagree on which
value counts: most keep the last, some keep the first, some refuse. A string can be written
with or without escapes. A number can be written in a way one parser rounds and another
rejects. The party that writes the request is the model, which is exactly the party the policy
is there to constrain, and it only needs one such difference:

```json
{ "name": "query", "arguments": { "sql": "drop table users", "sql": "select 1" } }
```

A gateway that evaluates the last `sql` and then relays the line as it came has approved
`select 1` and delivered both.

The rest of the traffic is relayed as the original line, byte for byte
([ADR-0001](0001-message-level-proxy.md)), which is the right default for messages the gateway
has no opinion about. Tool calls are the one kind it does have an opinion about.

## Decision

An allowed `tools/call` is never forwarded as the line the client sent. The gateway parses the
line once, writes the parsed request back as JSON, and uses that text for both purposes: it is
what goes to the server, and the policy is evaluated on what that text says (it is parsed
again for the evaluation). The original line is not used again.

- **One text, two readers.** Whatever the server's parser makes of the forwarded line, it is
  the line the decision was made on. A key that was repeated appears once, with the value the
  policy saw. Escapes are gone or uniform. A number that does not fit a double is whatever it
  was written back as (`1e999` becomes `null`), and the policy is asked about that.
- **The whole request is written back**, not just the arguments: the tool name, `params` and
  the envelope collapse the same way, and every other member (`_meta`, a progress token, task
  parameters) is carried along.
- **Shape is preserved.** Absent arguments stay absent and `null` stays `null`, although both
  are evaluated as an empty object. The gateway does not add, remove or reorder members.
- **The shape check comes first and uses the same text.** A request whose `params`, name or
  arguments are not those of a tool call is refused with `-32602` and is neither evaluated
  nor forwarded.
- **The forwarded line is bounded.** Writing a request back can make it longer than it came
  in. If it exceeds the message size limit, the call is denied rather than forwarded.
- **Anything that goes wrong denies.** A request that cannot be written back, an evaluation
  that throws, an enforcer that answers nonsense: the client gets the fixed "could not be
  evaluated safely" result, and nothing is sent.

The proxy has no way to forward a tool call other than the line the enforcer hands it, and it
cannot be constructed without an enforcer.

## Alternatives considered

**Relay the original line when the call is allowed.** Cheapest, and it keeps the promise of a
byte-for-byte proxy. It is the bypass described above, and no amount of care in the policy
language fixes it, because the policy never sees the bytes the server acts on.

**Refuse any request that repeats a key.** It removes the best-known difference between
parsers, and it needs a JSON parser of the gateway's own that reports duplicates at every
depth, since `JSON.parse` does not. It also leaves the other differences (escapes, number
forms, what a parser does with a lone surrogate) to be found one by one. Writing the request
back makes all of them irrelevant at once, with the platform's parser and serializer. Refusing
repeated keys is still worth doing for the envelope of messages that are relayed as received;
see the consequences.

**Evaluate the raw bytes with a canonical-form check** (accept only requests that are already
in a canonical JSON form). Honest clients do not send canonical JSON, so this would reject
ordinary traffic.

**Evaluate the first parse and forward its serialization, without parsing again.** Nearly the
same, and one value shorter: a number too large for a double parses to infinity, which is
written back as `null`. The policy would be asked about a number and the server would receive
`null`. Evaluating what the written text says closes that gap for the cost of a second parse.

## Consequences

- The server receives exactly what the policy evaluated, for any JSON a client can write. This
  is tested with requests spelled in hostile ways and with a property that reads the forwarded
  line back and evaluates it again.
- An allowed call is not byte-identical to what the client sent. Key order is kept, but
  spacing, escapes and number spellings are normalized. A server cannot tell, and a client
  never sees it.
- Integers beyond 2^53 lose precision and numbers beyond the range of a double become `null`.
  The policy and the server agree on the value, but it may differ from what the client meant.
  This is a documented limitation, not something the gateway can fix without its own number
  handling.
- Every tool call is parsed twice and serialized once. This is on the path of every call and
  is part of what the performance measurements have to cover.
- "The same text" is not "the same reading" for a server that matches member names loosely.
  Go's `encoding/json` ignores case, so to it `{"name":"echo","Name":"shell"}` names `shell`,
  while the policy evaluated `echo`; and other members of the request are forwarded as they
  are. A tool call whose request has a member that reads like `jsonrpc`, `id`, `method` or
  `params` without being it, or whose `params` has one that reads like `name` or `arguments`
  (another case, full-width letters, invisible characters), is therefore refused (`-32602`
  for a member of `params`; a member of the request itself is caught earlier, see below). The
  members of `arguments` are not checked this way, because their names belong to
  the tool: a call that carries `sql` and `SQL` is forwarded with both, and a policy for a
  server that reads names loosely has to deny the other spellings itself.
- Responses are not touched: the answer to an allowed call is relayed as the server wrote it.
- This covers what goes through the enforcer, which is every request whose method is
  `tools/call` to the gateway. A message that is something else to the gateway is relayed as
  the line the client sent ([ADR-0001](0001-message-level-proxy.md)), so it must not be a
  `tools/call` to anybody else. Two ways of writing such a message are known, and a client
  message written in either way is not relayed, whatever its method: a request is refused with
  `-32600`, a notification or a response is dropped.
  - `jsonrpc`, `id` or `method` written twice at the top of the message. The gateway's parser
    keeps the last value and a server's may keep the first, so
    `{"method":"tools/call","method":"ping",...}` would be a tool call to that server.
    `JSON.parse` does not report a repeated key, so the top level of the line is scanned for
    it. This is the refusal [ADR-0001](0001-message-level-proxy.md) names as the second half of
    closing the repeated-key gap.
  - A member at the top of the message that reads like `jsonrpc`, `id`, `method` or `params`
    without being it (`Method`, `PARAMS`), for the servers of the previous point.
- A repeated `params`, and repeated keys anywhere below the top level, are not refused: of a
  tool call only the last value is evaluated and forwarded, and in any other message they
  cannot turn it into a tool call.
- Names are compared after folding case, width and invisible characters. A name with more than
  30 combining marks in a row is not folded, because Unicode normalization of such a run takes
  time that grows with its square; it is treated as a look-alike and refused.
