# Roadmap

What is planned after version 0.1, in the order it is meant to be done, and what is not
planned at all. None of it is built, and none of it has a date: what exists today is
described in the [README](../README.md) and measured against its limits in
[Known limitations](limitations.md).

An idea that is not on this page goes here first, as an issue, before it goes into the code.

## Next, in order

1. **Pinning tool definitions.** Keep a hash of each tool's name, description and input
   schema, and warn or block when a server changes one. It closes two of the known gaps of
   the security suite: a tool description that carries instructions for the model
   (ATK-G-05) would at least not change unnoticed, and a tool that becomes another one
   between two listings (ATK-G-06) would be caught.
2. **A public benchmark of the attack suite.** Run the cases of `test/security` against
   other open source MCP gateways and publish the comparison, with a method anybody can
   repeat.
3. **The Streamable HTTP transport.** Today both sides are stdio, which means one gateway
   process per client, on the client's machine.
4. **Inspection of results.** Redact secrets in what a tool returns before it reaches the
   model. Today results are relayed unread and only their size is recorded (ATK-G-04).
5. **Approval through the protocol itself.** The `2026-07-28` revision has multi round-trip
   requests, with which a server can ask for input in the middle of a call. Where a client
   supports them, an approval could be asked for that way instead of by waiting and then
   deferring to a retry ([ADR-0005](adr/0005-wait-then-defer-approval.md) says why that is
   not what version 0.1 does).
6. **Buttons in Slack.** A notification carries a link to the web interface; approving from
   the message itself needs an application that receives Slack's requests.
7. **A condition that parses SQL.** Policies match patterns
   ([ADR-0007](adr/0007-patterns-instead-of-parsers.md)). A `sql` condition built on a real
   parser would understand statements instead of recognizing their beginnings, for one
   dialect at a time.
8. **OpenTelemetry export of the audit trail.**
9. **Several upstreams behind one gateway**
   ([ADR-0008](adr/0008-one-connection-one-upstream.md) says why there is one today).

## Smaller things, found while building

- **Keep normalized values for the length of one evaluation.** A policy of many rules that
  each normalize the same long argument misses its time target, because every rule does the
  work again ([Performance](performance.md#targets-that-were-missed)).
- **Retention.** Nothing ever deletes an approval, and the audit trail only grows.
- **Cancel a shared approval only when no gateway process waits for it.** Today the process
  that created an approval cancels it without knowing about waiters in other processes
  ([Known limitations](limitations.md#approvals)).
- **Record a decision and its audit event in one transaction.** They are two writes today,
  and the command says so when the second fails
  ([Known limitations](limitations.md#deciding-approvals)).
- **Windows.** A weekly run of the unit tests is all there is.

## Not planned

- **Detecting prompt injection**, by a model or by heuristics. The gateway decides which
  calls go through; it does not judge text.
- **Authenticating the actor** (OAuth, single sign-on) and roles for approvers beyond the
  list of names a rule gives.
- **A catalog or a marketplace of servers.**
- **Compliance mappings** beyond the self-assessment table of the README.
