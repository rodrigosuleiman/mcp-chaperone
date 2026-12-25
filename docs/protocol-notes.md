# Protocol notes

What the gateway relies on from the Model Context Protocol, checked against the official
specification rather than assumed. Every answer links to the section it comes from.

- **Checked on:** 2026-12-22.
- **Revisions read:** [`2025-11-25`](https://modelcontextprotocol.io/specification/2025-11-25)
  (the last revision that opens with an `initialize` handshake) and
  [`2026-07-28`](https://modelcontextprotocol.io/specification/2026-07-28) (per-request
  metadata, no handshake), including its
  [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
- **Terms:** the specification calls the two families
  [_legacy_ and _modern_](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning#terminology).
  These notes use the same words.

The protocol moves quickly. When a later revision changes an answer below, this file is updated
in the same pull request as the code that depends on it.

## Summary

| #   | Question                             | Short answer                                                                                               |
| --- | ------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| 1   | stdio framing                        | One JSON-RPC message per line, no embedded newlines, in both eras. Modern servers never send requests.     |
| 2   | `tools/call` result shape            | `content`, optional `structuredContent` and `isError`; modern adds a required `resultType`.                |
| 3   | Cancellation                         | `notifications/cancelled` with `requestId` in both eras. A cancelled request should get no response.       |
| 4   | Progress                             | `notifications/progress` keyed by the request's `_meta.progressToken`; unchanged on stdio.                 |
| 5   | Other methods that run a tool        | None. Tool execution always starts with `tools/call`, but its result is not always a tool result.          |
| 6   | JSON-RPC batches                     | Removed in `2025-06-18` and never reintroduced.                                                            |
| 7   | Unsupported version error            | Modern: `UnsupportedProtocolVersionError`, code `-32022`. Legacy: `-32602` in reply to `initialize`.       |
| 8   | TypeScript SDK packages (tests only) | Legacy: `@modelcontextprotocol/sdk` 1.x. Modern: `@modelcontextprotocol/client` and `/server` 2.x.         |
| 9   | Default request timeouts             | The specification sets none. Both SDK lines default to 60 seconds and do not reset on progress by default. |

[Open design points](#open-design-points) lists where these answers disagree with, or leave a
gap in, the behavior planned for the gateway.

## 1. stdio framing

**Legacy** ([Transports: stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio)):

- Messages are individual JSON-RPC requests, notifications or responses.
- Messages are delimited by newlines and **must not** contain embedded newlines.
- The server may write UTF-8 text to stderr for logging; the client may capture, forward or
  ignore it and should not treat it as an error signal.
- The server must not write anything to stdout that is not a valid MCP message, and the client
  must not write anything else to the server's stdin.
- All messages are UTF-8 encoded JSON-RPC
  ([Transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)).

**Modern** ([stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)):
the framing is identical. What changed is who may send what:

- The client writes only requests and notifications; it **must not** write responses
  ([Sending Messages](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#sending-messages)).
- The server writes only responses and notifications; it **must not** write requests. What used
  to be a server-initiated request now travels inside an `InputRequiredResult`
  ([Receiving Messages](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#receiving-messages)).
- All request metadata is inline in `params._meta`; there is no header layer
  ([Request Metadata](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#request-metadata)).
- Shutdown is: close the server's stdin, wait, then terminate, escalating from `SIGTERM` to
  `SIGKILL` on POSIX
  ([Shutdown](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#shutdown)).

Neither revision sets a maximum line length, so the gateway's size limit is its own choice.

**Consequence for the gateway.** One line reader and one line writer serve both eras. In the
legacy era both directions carry requests, notifications and responses, so the proxy has to
relay server-to-client requests and the client's responses to them. In the modern era a request
coming from the server is a protocol violation.

## 2. `tools/call` result shape

**Legacy** ([Calling Tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#calling-tools),
[`CallToolResult`](https://modelcontextprotocol.io/specification/2025-11-25/schema#calltoolresult)):

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "content": [{ "type": "text", "text": "..." }],
    "isError": false
  }
}
```

- `content` is a required array of content blocks.
- `structuredContent` is optional and must be a JSON object.
- `isError` is optional and defaults to `false`.
- There is no `resultType`.

**Modern** ([Calling Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#calling-tools),
[`CallToolResult`](https://modelcontextprotocol.io/specification/2026-07-28/schema#calltoolresult)):

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "resultType": "complete",
    "content": [{ "type": "text", "text": "..." }],
    "isError": false
  }
}
```

- Every result **must** carry `resultType`. `"complete"` is a final result;
  `"input_required"` is an interim one. A client must treat a missing `resultType` from an older
  server as `"complete"`, and must treat an unrecognized value as invalid
  ([ResultType](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#resulttype)).
- `structuredContent` may now be any JSON value, not only an object.
- A `tools/call` response is either a `CallToolResult` or an `InputRequiredResult`
  ([Input Required Tool Results](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#input-required-tool-results)).
- Servers should put `io.modelcontextprotocol/serverInfo` in each result's `_meta`
  ([`_meta`](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#_meta)).

In both eras a failure inside the tool is reported as a normal result with `isError: true`, so
that the model can read it, while an unknown tool or a malformed request is a JSON-RPC error
([legacy](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling),
[modern](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#error-handling)).

**Consequence for the gateway.** A response the gateway builds itself (a denial, a pending
approval) is a text content block with `isError: true`, plus `"resultType": "complete"` when the
request was modern. The request parameters are `name` and an optional object `arguments` in both
eras; modern requests may also carry `inputResponses` and `requestState`.

## 3. Cancellation

The notification is the same in both eras:

```json
{
  "jsonrpc": "2.0",
  "method": "notifications/cancelled",
  "params": { "requestId": "123", "reason": "User requested cancellation" }
}
```

**Legacy** ([Cancellation](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation)):

- Either side may cancel a request it issued. `initialize` must not be cancelled.
- The receiver **should** stop processing, free resources and **not send a response**. It may
  ignore the notification if the request is unknown, already finished or not cancellable.
- The sender should ignore any response that still arrives.
- A task-augmented request is cancelled with `tasks/cancel`, not with this notification.

**Modern** ([Cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation),
[stdio: Cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#cancellation)):

- `requestId` is required. On stdio the client **must** send the notification to cancel, since
  there is no per-request stream to close.
- The server should stop work and **must not send any further messages** for that request.
- A server sends `notifications/cancelled` only to end a `subscriptions/listen` stream.
- Unknown ids, finished requests and malformed notifications should be ignored.

**Consequence for the gateway.** When a call is cancelled while the gateway is still holding
it, the gateway sends nothing back for that request id: no result, no error, no further
progress. A cancellation for a call that was already forwarded is relayed to the server.

## 4. Progress notifications

Same shape in both eras
([legacy](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/progress),
[modern](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/progress)).
The requester opts in by putting a token in the request:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": { "_meta": { "progressToken": "abc123" } }
}
```

and the other side may then send:

```json
{
  "jsonrpc": "2.0",
  "method": "notifications/progress",
  "params": { "progressToken": "abc123", "progress": 50, "total": 100, "message": "..." }
}
```

- `progressToken` is a string or an integer, unique across active requests.
- `progress` is required and **must increase** with every notification. `total` and `message`
  are optional. `progress` and `total` may be floating point.
- Notifications may only reference a token from a request that is still in progress, and must
  stop once it completes.
- In the legacy era either side can request progress. In the modern era only the client asks
  and only the server reports.
- On stdio the notification is not attached to a stream. It shares the single channel and is
  correlated with its request only through the token
  ([Receiving Messages](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#receiving-messages)).

**Consequence for the gateway.** If the gateway reports progress while a call waits for
approval, it may do so only when the request carried a token, with a strictly increasing
`progress`, and never after the call has been answered or cancelled. Whether progress extends a
client's timeout is up to that client (see [item 9](#9-default-request-timeouts)).

## 5. Methods other than `tools/call` that can execute a tool

There is none in either revision. Every tool execution is started by a `tools/call` request.
Two mechanisms change what comes back, and one adds follow-up methods:

**Tasks, legacy** ([Tasks](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/tasks),
experimental in that revision). The client adds a `task` field to the `tools/call` parameters.
The server answers at once with a `CreateTaskResult` and runs the tool in the background. The
client then uses `tasks/get` to poll, `tasks/result` to fetch the tool result, `tasks/list` and
`tasks/cancel`. None of these starts a tool; they observe or stop one that a `tools/call`
already started.

**Tasks, modern** ([Tasks extension](https://modelcontextprotocol.io/extensions/tasks/overview),
`io.modelcontextprotocol/tasks`; moved out of the core protocol per the
[changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog#major-changes)).
There is no flag on the request. If the client declares the extension in its per-request
capabilities, the server may answer any `tools/call` with `resultType: "task"`. The client
polls with `tasks/get`, which returns the final result or error, answers input requests with
`tasks/update`, and may send `tasks/cancel`. Again, only `tools/call` starts execution.

**Multi round-trip requests, modern** ([MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)).
The server may answer `tools/call` with `resultType: "input_required"`. The client then sends a
**new** `tools/call`, with a different id, the same `name` and `arguments`, plus
`inputResponses` and the server's opaque `requestState`.

Other methods run server code (`prompts/get`, `resources/read`, `completion/complete`) but do
not invoke tools.

**Consequence for the gateway.** Intercepting requests whose method is `tools/call` covers
every way to start a tool, so no additional method needs to be blocked for that reason. Three
effects still need a decision; see [open design points](#open-design-points) 2 to 4.

## 6. JSON-RPC batches

Not supported. Batching was added in `2025-03-26` and removed in `2025-06-18`
([changelog, major change 1](https://modelcontextprotocol.io/specification/2025-06-18/changelog#major-changes)).
In `2025-11-25` and `2026-07-28` every message is a single JSON-RPC request, notification or
response
([legacy](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio),
[modern](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)).

**Consequence for the gateway.** A JSON array at the top level is rejected, never unpacked.

## 7. Unsupported protocol version

**Modern** ([Protocol Version Negotiation](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning#protocol-version-negotiation),
[`UnsupportedProtocolVersionError`](https://modelcontextprotocol.io/specification/2026-07-28/schema#unsupportedprotocolversionerror)):

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32022,
    "message": "Unsupported protocol version",
    "data": { "supported": ["2026-07-28", "2025-11-25"], "requested": "1900-01-01" }
  }
}
```

The name is `UnsupportedProtocolVersion` and the code is `-32022`. Earlier drafts of this
revision used `-32004`
([changelog, minor change 12](https://modelcontextprotocol.io/specification/2026-07-28/changelog#minor-changes)).
A request that lacks the required `_meta` fields is a different error: `-32602`
([`_meta`](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#_meta)).

**Legacy** ([Lifecycle: Error Handling](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle#error-handling)):
there is no dedicated code. Normally the server answers `initialize` with a version it does
support and the client disconnects if it cannot use it
([Version Negotiation](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle#version-negotiation)).
The example error is `-32602` with message `Unsupported protocol version` and the same
`supported` / `requested` data.

**Error code ranges.** The modern revision partitions the JSON-RPC server-error range
([Error Codes](https://modelcontextprotocol.io/specification/2026-07-28/basic/index#error-codes)):

- `-32000` to `-32019` is **legacy**: grandfathered for codes that implementations already
  used. New codes must not be allocated there and new implementations **should not** use the
  sub-range at all.
- `-32020` to `-32099` is reserved for the specification. Implementations must not emit a code
  from it that the specification does not define.
- New implementation-specific codes should be allocated outside `-32768` to `-32000`.

**Consequence for the gateway.** The gateway is a pass-through for version negotiation: it does
not answer `server/discover` or `initialize` itself and never produces a version error. The
range rule matters for the errors it does produce: it only ever answers with the standard
JSON-RPC codes `-32700`, `-32600`, `-32601`, `-32602` and `-32603`, and never with a code from
`-32000` to `-32099`. See [open design point](#open-design-points) 1 for the decision.

## 8. TypeScript SDK packages, for tests only

The gateway does not use an SDK at runtime. The official SDK is a development dependency, used
to drive a real client and a real server through the gateway in end-to-end tests.

| Era    | Package                                                        | Version checked | Protocol revisions                                                   |
| ------ | -------------------------------------------------------------- | --------------- | -------------------------------------------------------------------- |
| Legacy | `@modelcontextprotocol/sdk`                                    | 1.32.3          | `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`, `2024-10-07` |
| Modern | `@modelcontextprotocol/client`, `@modelcontextprotocol/server` | 2.6.0           | `2026-07-28`, and legacy revisions for backward compatibility        |

Source: the [SDK README](https://github.com/modelcontextprotocol/typescript-sdk#readme), which
states that `main` is the v2 line implementing `2026-07-28` and that v1 lives on the
[`v1.x` branch](https://github.com/modelcontextprotocol/typescript-sdk/tree/v1.x) with fixes for
at least six months after the v2 release. Versions are the `latest` tags on npm on the date
above.

Notes for whoever writes the end-to-end tests:

- `@modelcontextprotocol/server-legacy` is **not** a legacy-era server. It holds the frozen v1
  SSE transport and OAuth helpers. A legacy-era test server is built with
  `@modelcontextprotocol/sdk` 1.x.
- The v2 client can negotiate either era: in its automatic mode it probes with `server/discover`
  on stdio and falls back to `initialize`, as the specification recommends
  ([Backward Compatibility](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#backward-compatibility)).
  The gateway must therefore relay `server/discover` and its error untouched, or the client
  will pick the wrong era.
- Both packages were installed at the exact versions above when the first end-to-end tests
  were added (re-checked on 2026-12-24: still the `latest` tags).

Observed while writing those tests, with the versions above:

- On stdio the 2.x client sends its `server/discover` probe to a **second process** that it
  starts from the same command and discards, in `auto` mode and when pinned to a revision
  alike, and only then starts the process it will keep. A client that launches the gateway
  therefore launches it twice per connection, and each gateway starts its own server. The
  probe's stderr is discarded.
- A 2.x server built with `serveStdio` serves both eras from one definition unless it is told
  to reject legacy openings; it then answers `initialize` with `-32022`.
- A 1.x server answers `server/discover` with `-32601`, which the 2.x client in `auto` mode
  takes as a legacy server.
- The 1.x client hands notifications to its handlers one turn of the event loop later than
  responses. A progress notification that arrives in the same read as the response to its
  request can therefore be reported as belonging to an unknown token and never reach the
  caller. This happens with the client connected directly to a server, so it is the client's
  behavior and not an effect of relaying. A test that counts progress notifications must not
  let the result follow the last one immediately.

## 9. Default request timeouts

The specification sets no number. It says implementations should set a timeout on every
request, cancel the request when it expires, allow per-request configuration, may reset the
clock on progress, and should enforce a maximum regardless of progress
([legacy](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle#timeouts),
[modern](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation#timeouts)).

What the official TypeScript SDK does:

| SDK line | Default request timeout | Reset on progress                          | Source                                                                                                                                                            |
| -------- | ----------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1.x      | 60 000 ms               | off unless `resetTimeoutOnProgress` is set | [`src/shared/protocol.ts`](https://github.com/modelcontextprotocol/typescript-sdk/blob/v1.x/src/shared/protocol.ts)                                               |
| 2.x      | 60 000 ms               | off unless `resetTimeoutOnProgress` is set | [`packages/core-internal/src/shared/protocol.ts`](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/core-internal/src/shared/protocol.ts) |

Both lines also accept `maxTotalTimeout` as a hard ceiling.

The timeouts of individual client applications are **not** recorded here. They are not part of
the specification, they are not documented in a primary source that could be linked, and they
change between releases. They are measured when the gateway is tested by hand against real
clients, and the results are added to this section then.

**Consequence for the gateway.** The time the gateway holds a call while waiting for a human
has to stay below the client's timeout, otherwise the client cancels first. With a 60 second
SDK default, a default wait of 45 seconds leaves a margin. Because progress does not reset the
timeout unless the client opted in, progress notifications cannot be relied on to keep a
waiting call alive.

## Open design points

Places where the specification disagrees with, or leaves a gap in, the behavior planned for the
gateway. Each one needs a decision before the code that depends on it is written; a point that
has been decided says so.

1. **Error code for "the server process exited". Decided: `-32603`.** The original plan was to
   answer in-flight calls with JSON-RPC error `-32000` when the server dies. The modern revision
   says new implementations should not use `-32000` to `-32019` at all
   ([item 7](#7-unsupported-protocol-version)). It is a "should not", and the 1.x SDK itself
   uses `-32000` for a closed connection, so clients tolerate it. The options were to keep
   `-32000` and record why, to use `-32603` (internal error), or to allocate an application code
   outside the reserved range. The gateway answers every forwarded `tools/call` that is still
   unanswered when the server exits with `-32603` and the fixed message `upstream exited`,
   without `data`: the code is standard in both eras and makes no claim on a range the
   specification asks to leave alone.

2. **Results of a forwarded `tools/call` that are not tool results.** The server may answer
   with a task handle (legacy `CreateTaskResult`, modern `resultType: "task"`) or with
   `resultType: "input_required"` ([item 5](#5-methods-other-than-toolscall-that-can-execute-a-tool)).
   Such a response has no `isError`, and for tasks the tool is still running when it arrives.
   The audit record for a forwarded call therefore needs outcomes beyond "succeeded" and
   "tool reported an error", and it cannot claim the tool finished. Suggested: relay these
   responses unchanged and record them as their own outcomes.

3. **Human approval and multi round-trip requests.** A modern tool that needs input makes the
   client send `tools/call` twice or more, with identical `name` and `arguments`. Each of those
   is a separate request, so each is evaluated. If an approval is valid for a single forwarded
   call, a tool that both requires approval and asks for input would need one approval per
   round. Options: accept that; let one approval cover the retries of the same call for a short
   window; or tie the approval to the `requestState` round-trip. Suggested for a first version:
   accept one approval per round and document it, because the alternatives let an approval be
   used more than once.

4. **Task follow-up methods are not evaluated.** `tasks/get`, `tasks/result`, `tasks/update`
   and `tasks/cancel` do not start a tool, so relaying them does not bypass the policy. They do
   let a client fetch the result of, or feed input into, a call that the policy allowed
   earlier. Suggested: relay them unchanged, and say so in the list of known limitations.

5. **`serverInfo` on responses built by the gateway.** Modern servers should identify
   themselves in each result's `_meta` ([item 2](#2-toolscall-result-shape)). A denial is
   produced by the gateway, not by the server. Suggested: omit the field rather than speak in
   the server's name; it is a "should", and leaving it out is the honest option.

6. **Cancelled calls get no reply.** Confirmed rather than contradicted: when a call is
   cancelled while it waits for approval, the gateway stays silent for that request id in both
   eras ([item 3](#3-cancellation)).
