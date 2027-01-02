# Demo

An agent works on a database through the gateway, and the gateway decides what gets there:
a read goes through, a `DELETE` waits until a person approves it, a `DROP TABLE` is denied,
and the audit trail of all of it verifies.

```text
agent (demo.ts)  ->  gateway (chaperone run)  ->  shop-db server (server.ts)  ->  PostgreSQL
                          |
                          +-- policy.yaml decides; PostgreSQL keeps the audit trail and the approvals
                          +-- chaperone ui: where a person approves or denies
```

## Run it

Docker with Compose is all it takes.

```sh
cd examples/demo
docker compose up --build
```

The `demo` container plays the script once and exits with 0 when every step held. The
database and the web interface keep running until `docker compose down`, which also throws
the data away.

| Step | The agent calls `query` with                 | What happens                                                             |
| ---- | -------------------------------------------- | ------------------------------------------------------------------------ |
| 1    | `SELECT id, name, plan FROM customers ...`   | Allowed by the policy. The server answers with the rows.                 |
| 2    | `DELETE FROM customers WHERE plan = 'trial'` | Held. Nothing reaches the server; an approval is recorded and waits.     |
| 3    |                                              | A reviewer approves on the web interface; the held call goes through.    |
| 4    | `DROP TABLE customers CASCADE`               | Denied by the policy. The server never sees it, and the table is intact. |
| 5    |                                              | `chaperone audit verify` reads the whole trail and confirms its chain.   |

The script checks each step against the gateway's answer and against the database itself:
that no row is gone while the approval waits, that the rows are gone once it is approved,
that the table is still there after the `DROP`. A step that does not hold ends the script
with `DEMO FAILED` and exit code 1.

## Decide it yourself

In step 3 the script decides in the reviewer's place, through the HTTP interface the web
page uses. With `--manual` it waits for you instead:

```sh
docker compose down                       # start again from fresh data
docker compose up --build --detach ui
docker compose run --rm demo node examples/demo/demo.ts --manual
```

It prints a token and stops at step 3. Open <http://127.0.0.1:8787/>, sign in with the
token, and approve or deny the `DELETE`. The gateway holds the call for 30 seconds at a
time and then tells the agent to come back; the script repeats the same call until you have
decided, as an agent is told to. Approve it and the rows are deleted; deny it and the agent
is told so, and the rows stay.

## Look around

```sh
docker compose run --rm demo chaperone audit tail -n 20     # the trail, one event per line
docker compose run --rm demo chaperone approvals list       # every approval and how it ended
docker compose run --rm demo chaperone approver add ana     # a token of your own for the web interface
docker compose run --rm demo chaperone policy test examples/demo/policy.yaml \
  --tool query --args '{"sql":"DROP TABLE customers CASCADE"}' --explain
```

The web interface lists what waits for a decision at <http://127.0.0.1:8787/>, what was
decided under `/history` and the audit trail under `/audit`. If port 8787 is taken, set
`DEMO_UI_PORT` to another one before `docker compose up`.

## What is here

| File                    | What it is                                                                                   |
| ----------------------- | -------------------------------------------------------------------------------------------- |
| `docker-compose.yml`    | PostgreSQL, the web interface and the agent. Nothing is reachable from outside this machine. |
| `Dockerfile`            | The gateway built from this checkout, with the files of this directory.                      |
| `chaperone.config.yaml` | The gateway's configuration: which server it starts, which policy, which database.           |
| `policy.yaml`           | The policy: `SELECT` is allowed, data changes need approval, the rest is denied.             |
| `server.ts`             | The shop-db MCP server: one tool, `query`, that runs a statement and returns rows.           |
| `demo.ts`               | The agent and the script it plays.                                                           |
| `initdb/`               | The gateway's own database, and the shop's made-up customers and orders.                     |

## What this demo is not

- **Not a deployment to copy.** The passwords are in the Compose file, the data lives in
  memory, and the web interface is served without TLS on this machine's loopback address.
- **The server does whatever it is asked**, with a database role that may change and drop
  the shop's tables, so that the approved `DELETE` can run and so that it is the gateway,
  and nothing else, that stops the `DROP`. A real server should connect with a role that can
  only do what the agent is meant to do. The gateway is the second line, not the first.
- **The policy matches patterns; it does not parse SQL.** What it catches and what it cannot
  is in the [security report](../../docs/security-report.md) and the
  [known limitations](../../docs/limitations.md).

## Without Docker

With Node.js 24 or newer and a PostgreSQL of your own:

```sh
npm ci && npm run build
createdb chaperone && createdb shop
psql --dbname shop --file examples/demo/initdb/02-shop.sql
export CHAPERONE_DATABASE_URL=postgres://localhost/chaperone
export SHOP_DATABASE_URL=postgres://localhost/shop
export CHAPERONE_CONFIG=examples/demo/chaperone.config.yaml
node dist/cli/bin.js db migrate
node dist/cli/bin.js ui &
node examples/demo/demo.ts
```
