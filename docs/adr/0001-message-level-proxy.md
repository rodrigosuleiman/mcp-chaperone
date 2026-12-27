# ADR-0001: Message-level proxy, no MCP SDK in the core

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

The gateway sits between an MCP client and an MCP server on stdio. It has to decide about one
kind of message, `tools/call`, and stay out of the way of everything else: the handshake of the
older protocol revisions, the per-request metadata of the newer ones, capabilities, resources,
prompts, progress, cancellation, extensions that do not exist yet.

There are two ways to build that. One is to terminate the protocol on both sides with the
official SDK: be a server to the client and a client to the server, and re-issue each request.
The other is to treat the connection as a stream of JSON-RPC lines and look only at the
envelope of each one.

The protocol changes quickly. Two revisions with different connection models are in use at the
same time (see [protocol notes](../protocol-notes.md)), and the SDK ships as two major lines,
one per model. A security control also has a requirement an ordinary client does not: it must
be possible to say exactly which bytes reached the server.

## Decision

The core relays JSON-RPC messages at the level of lines and envelopes and does not depend on
the MCP SDK.

- Each line is parsed once, to classify it as a request, a notification, a response, a batch or
  an invalid message. Nothing else about it is interpreted unless the method is `tools/call`.
- A message that is relayed is written as the original line, byte for byte. The gateway does
  not rebuild messages it has no reason to change.
- The gateway never takes part in version negotiation and never answers on the server's
  behalf, except to refuse a message or to report that the server is gone.
- Unknown methods and unknown fields pass through. Only a small, fixed set of messages is
  stopped regardless of any policy: lines that are not JSON-RPC, batches, responses nobody asked
  for, requests that reuse a pending id, `tools/call` sent as a notification, and method names
  that are disguised spellings of `tools/call`.
- The SDK is a development dependency only, used by the end-to-end tests to prove that real
  clients and servers of both protocol eras work through the gateway.

## Alternatives considered

**Terminate the protocol with the SDK on both sides.** The SDK would do the framing, the
handshake and the typing. It was not chosen because the gateway would then support exactly the
protocol features the SDK version in use supports, and would have to re-implement or forward
each one explicitly: a new method or capability would be blocked or mangled until the gateway
caught up. It would need both SDK lines at once to serve both eras. And a re-issued request is
a new message built by a library, so the bytes the server receives are no longer the bytes the
client sent, which is the opposite of what an auditable control needs.

**Use only the SDK's transport and types, and write the relay by hand.** This keeps a large
runtime dependency for a small part of it: the framing and the envelope check are a few hundred
lines, and they have requirements the SDK transport does not meet, such as dropping an
oversized line without buffering it and answering malformed input instead of throwing.

**Relay bytes without parsing, and parse only lines that contain `tools/call`.** Cheaper, but
unsafe: whether a line is a `tools/call` cannot be decided without parsing it (escapes in the
method name, duplicate keys), and responses could not be matched to requests.

## Consequences

- New protocol features that do not start a tool work through the gateway without a change.
- The gateway owns its framing and JSON-RPC envelope handling, including their limits and
  failure modes, and has to test them itself. That is the code a security review would want to
  read anyway.
- A change in how tools are executed (another method that starts a tool) is not noticed
  automatically. The protocol notes are checked against each new revision for that reason.
- A relayed line is the client's own bytes, so a JSON object that repeats a key reaches the
  server with both. The gateway classifies by the value its parser keeps, the last one; a server
  whose parser keeps the first would read something else. For a message that repeats `method`
  this means the gateway and the server can disagree on whether it is a `tools/call`. Closing
  it has two parts. The first is done: an allowed `tools/call` is forwarded as the serialization
  of the parsed value that was evaluated, not as the original line, so repeated keys collapse to
  what the policy saw ([ADR-0003](0003-forward-what-was-evaluated.md)). The second is not: a
  client message that repeats an envelope key (`jsonrpc`, `id`, `method`) should be refused
  rather than relayed, because that is the one case re-serializing tool calls does not cover.
  Until then, a message with `tools/call` as the first `method` and another method as the last
  is relayed as received, and a server whose parser keeps the first value would run it without
  the policy having seen it. The behavior is pinned by tests.
- The gateway cannot use SDK conveniences such as typed results. Where it needs to look inside
  a message, it validates the few fields it uses.
- No runtime dependency is added for the protocol, which keeps the dependency audit small.
