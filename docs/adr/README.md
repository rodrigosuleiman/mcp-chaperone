# Architecture decision records

Non-trivial architecture decisions are recorded here, one page each, so that the reasoning
survives longer than the discussion that produced it.

- Copy [0000-template.md](0000-template.md) to `NNNN-short-title.md`, using the next free number.
- An accepted ADR is not edited to change its decision. Write a new ADR that supersedes it and
  update the status of the old one.

| No.                                               | Title                                                                | Status   |
| ------------------------------------------------- | -------------------------------------------------------------------- | -------- |
| [0001](0001-message-level-proxy.md)               | Message-level proxy, no MCP SDK in the core                          | Accepted |
| [0002](0002-first-match-deny-by-default.md)       | First matching rule wins; deny by default                            | Accepted |
| [0003](0003-forward-what-was-evaluated.md)        | Forward what was evaluated                                           | Accepted |
| [0004](0004-write-ahead-audit-with-hash-chain.md) | Write-ahead audit with a hash chain                                  | Accepted |
| [0005](0005-wait-then-defer-approval.md)          | Approval by waiting, then deferring to a retry                       | Accepted |
| [0006](0006-postgresql-only-durable-store.md)     | PostgreSQL as the only durable store                                 | Accepted |
| [0007](0007-patterns-instead-of-parsers.md)       | Linear-time patterns and normalizers instead of parsers              | Accepted |
| [0008](0008-one-connection-one-upstream.md)       | One connection, one upstream; coordination only through the database | Accepted |
