# ADR-0004: Write-ahead audit with a hash chain

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

The audit trail has to answer one question after the fact: what did the agent try, what did
the gateway decide, and what reached the server. Two things can make the answer wrong.

- **A call that ran and left no record.** If the gateway forwards first and records
  afterwards, a crash, a full disk or a database that went away between the two leaves a tool
  call that happened and that nobody can show happened. This is the worst outcome, and it is
  exactly what an attacker who can make the database slow would aim for.
- **A record that was changed afterwards.** The trail lives in a database someone
  administers. A row can be edited, removed or added by whoever holds the right role, and a
  table by itself does not show that this happened.

The trail is written by several processes at once: one gateway per client connection, and
later the process that records approval decisions
([ADR-0008](0008-one-connection-one-upstream.md)). They share nothing but the database
([ADR-0006](0006-postgresql-only-durable-store.md)).

## Decision

**The decision is recorded before the call is forwarded.** For every tool call the gateway
writes a `call_decision` event and waits for the database to confirm it. Only then is the
call written to the server. When the call has ended, a `call_completed` event with the same
`call_id` says how. If the decision cannot be recorded, the call is denied; `audit.on_failure:
allow` turns that into "forward and log the event to stderr" for those who prefer availability,
and the gateway warns about that setting every time it starts.

**Every event is chained to the one before it.** An event's `hash` is the SHA-256 of the
previous event's hash, a line feed, and the canonical JSON of the event: every column except
its position (`seq`) and the hash itself, with `prev_hash` among them, absent values as
`null` and the time as an ISO 8601 string in UTC. The first event has no previous hash.

**Appends are serialized across processes.** An append runs in a transaction that takes an
advisory lock held until the transaction ends, reads the hash of the last event, computes the
new hash and inserts. Two processes can therefore never chain to the same event.

**The table is insert-only.** A trigger refuses every `UPDATE`, `DELETE` and `TRUNCATE` on
`audit_events`, whether or not the statement matches a row.

**Verification reads the trail in order** and stops at the first event that does not fit:
its position does not grow (`out_of_order`), it does not carry the hash of the event before
it (`broken_link`), or its own hash is not the hash of what the row holds (`hash_mismatch`).
Given the hash the trail ended at when it was last looked at, it also reports a trail that no
longer ends there (`head_mismatch`). It keeps only the last position and hash, so a trail of
any length is checked in constant memory.

## Alternatives considered

- **Record after forwarding**, or record asynchronously from a queue. Faster: the call does
  not wait for the database. But a call can then run without a record, which defeats the
  purpose. The cost of the chosen order is one committed write on the path of every call.
- **Record in the same transaction as the call.** There is no such transaction: the call
  goes to another process over a pipe. The two-event form is what is left, and its failure
  mode is honest: a decision without a completion means the call may have run.
- **No chain, only the insert-only trigger.** The trigger stops mistakes and ordinary roles.
  The owner of the table and a superuser can disable or drop it, and then nothing shows that
  rows changed.
- **A Merkle tree or signed checkpoints.** A tree gives short proofs that one event is in the
  trail, and signatures bind the trail to a key the database administrator does not hold.
  Both need key management or a second service, and the question this version has to answer
  is only "was the trail changed". A linear chain answers it with one pass and no keys.
- **A database sequence or the commit order instead of a lock.** Sequence numbers are handed
  out before commit, so two transactions can commit in the other order, and an event could
  be chained to one that is not visible yet. The lock makes "read the last hash, insert"
  one step.
- **Hashing the row as the database stores it.** That would tie the hash to PostgreSQL's
  text form of `jsonb` and of timestamps. The canonical JSON of the event is the same in any
  store and in an export.
- **Leaving the first event unanchored**, so that a trail whose oldest events were archived
  still verifies. Then removing events from the beginning would go unnoticed. A trail that
  does not start with an event without a previous hash is reported as broken.

## Consequences

- An allowed call costs two appends, and the first one is on its path: the gateway reads
  nothing further from the client while a decision is being recorded. A slow database slows
  every message down.
- Appends from all processes go through one lock. That bounds the rate at which the whole
  deployment can record events to what one connection at a time can insert.
- **What verification finds:** a row that was changed, removed from the middle or the
  beginning, inserted, or moved, at the position where the chain stops fitting.
- **What it does not find without outside help:** events removed from the end, and a trail
  that was rewritten from some event on with every later hash computed again. Both leave a
  chain that fits. They are found only by comparing against a hash noted somewhere the
  database administrator cannot reach, which is why the head of the trail is meant to be
  written down elsewhere at intervals. The position of an event is not part of its hash:
  renumbering events without changing their order is not detected, and changes nothing about
  what the trail says.
- The trigger does not stop the owner of the table or a superuser. It is there so that
  nothing changes the trail by accident or through an ordinary role; the chain is what makes
  a deliberate change visible.
- Positions can skip numbers (a transaction that was rolled back leaves a hole). A hole is
  not evidence of anything; a broken link is.
- An archive or a retention job cannot simply delete old rows: it has to keep the hash it
  cut at, or the remaining trail no longer verifies from its beginning. Nothing in this
  version deletes events.
