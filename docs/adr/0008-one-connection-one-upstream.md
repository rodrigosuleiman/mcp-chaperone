# ADR-0008: One connection, one upstream; processes coordinate only through the database

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Over stdio, an MCP client starts its server as a child process and owns its lifetime. The
gateway takes the server's place in the client configuration and starts the real server
itself. Several clients, or several windows of the same client, each start their own copy.

Besides relaying, the product has parts that are not tied to one connection: people approve
or deny pending calls from a web page or a terminal, and the audit trail is read and verified
from the command line. Somehow a decision taken in one process has to reach the gateway that
is holding the call.

The gateway is also a security boundary. Whatever it listens on is attack surface, and
whatever it shares between connections is a way for one agent to affect another.

## Decision

`chaperone run` serves exactly one client connection and supervises exactly one upstream
server.

- The client starts one `chaperone run` per connection. That process starts the upstream as a
  child of its own, relays between the two, and exits when either side goes away. It opens no
  port and no socket, and it never restarts the upstream.
- The upstream cannot outlive the gateway. Closing the client's end, `SIGTERM`, `SIGINT` and
  `SIGHUP` all end it in stages (close its stdin, `SIGTERM`, `SIGKILL`), and the gateway's exit
  code reports how the upstream ended.
- Everything that is not part of a connection runs as a separate process: the approval web
  interface is a daemon of its own, started by whoever administers the gateway, and approvals
  and audit queries from a terminal are ordinary short-lived commands.
- These processes never talk to each other directly. They share one PostgreSQL database and
  nothing else: state changes are rows, and a waiting gateway learns about a decision from the
  database.
- Configuration is one file per gateway, named by `--config` or `CHAPERONE_CONFIG`. Without it
  the gateway does not start.

## Alternatives considered

**One long-running gateway daemon that all clients connect to.** It would hold one upstream
per client, or share upstreams, and could keep approvals in memory. Not chosen: a stdio client
expects to start and stop its server, so a daemon needs a shim process per client anyway, plus
a local socket with its own authentication. A crash or a stuck call would affect every agent
on the machine, and state shared between connections is exactly what a security boundary
should not have.

**Several upstreams behind one `chaperone run`.** Convenient for clients, but it turns the
gateway into an aggregator: tool names have to be namespaced, capabilities merged, and requests
routed, all of which means rewriting messages the gateway otherwise relays untouched. Left for
a later version.

**Direct communication between the web interface and the gateways** (a local socket, HTTP
callbacks, signals). Faster than going through the database, but every gateway would have to
listen for something, the web interface would have to discover gateways, and there would be a
second place, besides the database, where the truth about an approval lives.

**An embedded database or files instead of a server database.** Fewer moving parts for a
single user, but concurrent gateways and the web interface need atomic state transitions and
change notification across processes, which is what a database server is for.

## Consequences

- A connection is isolated by the operating system: one agent's gateway cannot see another's
  messages, and a failure takes down one connection only.
- Starting and stopping follow the client. There is nothing to install as a service in order to
  relay; only the approval web interface is long-running.
- The gateway has no network attack surface of its own.
- Every gateway that needs approvals or a durable audit trail needs a database connection, and
  the database is a dependency of the whole system. What a gateway does when it cannot reach it
  is a decision of its own.
- Waiting for a human decision costs a database round trip and a notification rather than an
  in-process callback.
- The same server started by five clients runs five times. That is how stdio servers already
  behave without the gateway.
