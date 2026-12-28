# ADR-0006: PostgreSQL as the only durable store

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

The gateway has to keep two things beyond the life of a tool call: the audit trail, and the
approvals with the people allowed to decide them. Both are shared. Every client connection
runs a gateway process of its own ([ADR-0008](0008-one-connection-one-upstream.md)), and the
web page and the commands that approve calls or read the trail are separate processes again,
possibly on other machines. They coordinate only through what they store.

What the store must do follows from that:

- **Serialize appends across processes.** Each audit event is chained to the one before it by
  a hash, so two processes must never append after the same event.
- **Decide races atomically.** An approval is granted once, a grant is consumed once, whoever
  asks.
- **Wake a waiting process.** A gateway holding a call has to learn that someone decided it,
  without polling fast.
- **Refuse changes to history.** Rows of the audit trail are inserted and never updated.
- **Survive a crash** between the decision being recorded and the call being forwarded.

The store is also the part of the gateway most exposed to what a model sends: tool names and
arguments end up in it.

## Decision

PostgreSQL is the only store that keeps anything. `store.driver` takes two values:

- `postgres`, for every real use. Appends take an advisory lock held to the end of the
  transaction; migrations take a session lock. The schema changes only through numbered,
  forward-only SQL migrations that `chaperone db migrate` applies, each in a transaction;
  `chaperone run` never migrates, and refuses to start on a schema that is not the one it was
  built for.
- `memory`, for tests and for trying the gateway without a database. Nothing survives the
  process, nothing is shared between processes, only the most recent events are kept, and
  calls that require approval are denied.

Both drivers implement one interface and pass the same contract tests, so that the memory
driver is a faithful stand-in and never a second product.

The driver is `pg`, with SQL written by hand. Every value is a parameter: no value is ever
made part of the text of a statement. The pool is small (five connections per process at
most), with a time limit to connect and a time limit per statement, and a bound on how many
operations may wait.

PostgreSQL cannot hold every string a client can send: `text` and `jsonb` refuse the NUL
character, and a UTF-16 surrogate without its pair has no UTF-8 form. A string with either
is stored as `[ESCAPED]` followed by the string as JSON text, and restored when read; a string
that starts with that marker is stored the same way, so reading is never ambiguous. Every
other string is stored as it is. An event is therefore never lost because of what it
contains, which matters because the events a hostile client causes are the ones worth having.

## Alternatives considered

- **SQLite.** No server to run, and enough for one machine. But the gateway's processes may
  not share a file system, writers block each other at the level of the whole file, and
  there is nothing like `LISTEN`/`NOTIFY`: a waiting gateway would have to poll. It would
  also be a second SQL dialect to keep honest.
- **Append-only files (JSON lines).** The simplest audit trail. But cross-process ordering
  needs file locks that behave differently per platform and not at all on network file
  systems, approvals need atomic updates that files do not give, and querying means reading
  everything.
- **Supporting several databases** (MySQL, SQLite and PostgreSQL behind one interface). Each
  has its own locking, notification and JSON behavior, which are exactly the parts the
  guarantees rest on. One database tested thoroughly is worth more than three tested thinly.
- **An ORM or a query builder.** The statements are few and the guarantees depend on their
  exact shape (which lock, which statement reads after it). Generated SQL would hide that.
- **A message broker or a key-value store** for the waiting and the races. A second service
  to run, with the audit trail still needing a database.
- **Refusing strings PostgreSQL cannot hold.** Simpler, and wrong: with `audit.on_failure:
deny` an allowed call with a NUL in an argument would be denied because of the audit trail,
  and a client could keep its denied attempts out of the trail by putting a NUL in its own
  name.

## Consequences

- Running the gateway for real needs a PostgreSQL database and one command (`chaperone db
migrate`) before the first start and after an upgrade that changes the schema. The gateway
  says so, with exit code 78, instead of starting.
- The guarantees about ordering and races are PostgreSQL's, used as documented, and are
  tested against a real server: the integration tests need one, and continuous integration
  fails without it instead of skipping.
- A superuser of the database can still rewrite it. The hash chain exists so that this is
  detectable; it does not prevent it.
- Whoever reads the tables with SQL sees `[ESCAPED]"..."` in the rare rows that needed it,
  and has to know what it means. The gateway's own commands show the original text.
- The memory driver is not a deployment option. It is documented as such, and the gateway
  warns at startup when it is used.
- Other databases are out of scope. Adding one means a new driver that passes the same
  contract tests, and a new ADR.
