# Performance

What the gateway costs, measured: the time it adds to a message it relays and to a tool call
it allows, how many calls it takes per second, how much memory its process holds, how long it
takes to start, and how long its slower operations take on large inputs.

Every number below was measured with the benchmarks in `test/perf`, on the machine described
under [Results](#results), against the compiled gateway. Where a measurement has a target, the
table says whether it was met. Two targets were missed, and
[Targets that were missed](#targets-that-were-missed) says by how much and why. The numbers are
from one machine and one run: they say what order of magnitude to expect, not what another
machine will do. Nothing in continuous integration fails because of them.

## Results

<!-- results:start -->

Measured on 2027-01-01.

| | |
|---|---|
| Processor | Intel(R) Xeon(R) Processor @ 2.80GHz, 2 logical cores |
| Memory | 7.8 GiB |
| Operating system | Linux 6.18.44-fc-v5796 (x64) |
| Node.js | v24.24.0 |
| PostgreSQL | 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1), on the same machine, default settings |

| ID | What was measured | Result | Target | Verdict | Other numbers |
|---|---|---|---|---|---|
| PERF-01a | Policy evaluation: 100 rules, 99 of them about other tools, the last one allows the call; 10,047 bytes of arguments | p95 327 µs | p95 < 1 ms | met | median 284 µs, p95 327 µs, p99 396 µs, slowest 2.83 ms, over 100,000 runs |
| PERF-01b | Policy evaluation: 100 rules about the tool called, 99 comparing two short arguments, the last one allows the call; 10,047 bytes of arguments | p95 353 µs | p95 < 1 ms | met | median 315 µs, p95 353 µs, p99 385 µs, slowest 1.08 ms, over 100,000 runs |
| PERF-01c | Policy evaluation: 100 rules about the tool called, each normalizing the long argument with four normalizers and searching it for a pattern, the last one allows the call; 10,047 bytes of arguments | p95 36.3 ms | p95 < 1 ms | **not met** | median 35.7 ms, p95 36.3 ms, p99 36.6 ms, slowest 37 ms, over 1,000 runs |
| PERF-02a | Policy evaluation: 500 rules about the tool called, each comparing two short arguments, none matches; 10,047 bytes of arguments | p95 227 µs | — | recorded | median 184 µs, p95 227 µs, p99 380 µs, slowest 737 µs, over 100,000 runs |
| PERF-02b | Policy evaluation: 500 rules about the tool called, each normalizing the long argument with four normalizers and searching it for a pattern, none matches; 10,047 bytes of arguments | p95 181 ms | — | recorded | median 179 ms, p95 181 ms, p99 182 ms, slowest 184 ms, over 200 runs |
| PERF-03 | A small request the gateway only relays (`ping`); 20,000 round trips on each side, one at a time | 94.1 µs added at p95 | p95 < 2 ms added | met | 70.4 µs added at the median. Through the gateway: median 131 µs, p95 179 µs, p99 327 µs. Server alone: median 60.2 µs, p95 85.2 µs, p99 111 µs |
| PERF-04 | A `tools/call` the policy allows, audit trail in memory (the `memory` store); 20,000 round trips on each side, one at a time | 331 µs added at p95 | p95 < 5 ms added | met | 274 µs added at the median. Through the gateway: median 338 µs, p95 423 µs, p99 1.26 ms. Server alone: median 64.6 µs, p95 92 µs, p99 119 µs |
| PERF-05 | A `tools/call` the policy allows, audit trail in a local PostgreSQL; 5,000 round trips on each side, one at a time | 2.02 ms added at p95 | p95 < 15 ms added | met | 1.7 ms added at the median. Through the gateway: median 1.76 ms, p95 2.12 ms, p99 3.86 ms. Server alone: median 67.1 µs, p95 100 µs, p99 219 µs |
| PERF-06a | Allowed calls per second through one gateway, audit trail in memory; 20,000 calls, at most 32 unanswered at a time | 4,018 calls per second | — | recorded | The server alone takes 93,551 calls per second |
| PERF-06b | Allowed calls per second through one gateway, audit trail in a local PostgreSQL; 5,000 calls, at most 32 unanswered at a time | 529 calls per second | — | recorded | Each call is two audit events, each written in a transaction of its own |
| PERF-07 | Audit events per second with 4 gateways recording in one PostgreSQL; 1,250 allowed calls through each at the same time, at most 32 unanswered per gateway | 1,000 events per second | — | recorded | 10,003 events in 10 s, which is 500 calls per second over the 4 gateways |
| PERF-08a | Resident memory of the gateway process at rest: started, handshake done, one call made; audit trail in memory | 91.8 MiB | < 120 MiB | met |  |
| PERF-08b | Resident memory of the same process after 100,000 allowed calls, read every 10,000 calls; audit trail in memory | 245 MiB at the end, 245 MiB at the highest reading | < 120 MiB, and no growth from one reading to the next over the second half | **not met** | Readings, in MiB: 161, 219, 222, 227, 237, 243, 243, 243, 244, 245. Trend over the second half: 0.506 MiB per reading (counted as growth above 1% of the last reading) |
| PERF-08c | Resident memory of a gateway process after 100,000 allowed calls, read every 10,000 calls; audit trail in memory, Node.js started with `--max-old-space-size=48` | 130 MiB at the end, 130 MiB at the highest reading | — | recorded | Readings, in MiB: 123, 128, 129, 129, 130, 130, 130, 130, 130, 130. Trend over the second half: 0.0133 MiB per reading (counted as growth above 1% of the last reading) |
| PERF-08d | Resident memory of the gateway process at rest: started, handshake done, one call made; audit trail in a local PostgreSQL | 92.5 MiB | < 120 MiB | met |  |
| PERF-08e | Resident memory of the same process after 20,000 allowed calls, read every 2,000 calls; audit trail in a local PostgreSQL | 210 MiB at the end, 210 MiB at the highest reading | < 120 MiB, and no growth from one reading to the next over the second half | **not met** | Readings, in MiB: 156, 159, 170, 170, 170, 170, 200, 210, 210, 210. Trend over the second half: 9.03 MiB per reading (counted as growth above 1% of the last reading) |
| PERF-09a | From starting the gateway process to its record that it is ready (configuration and policy loaded, store checked, server process started, not waited for), audit trail in memory; 20 starts | p95 275 ms | < 1 s | met | median 269 ms, slowest 278 ms |
| PERF-09b | From starting the gateway process to its record that it is ready (configuration and policy loaded, store checked, server process started, not waited for), audit trail in a local PostgreSQL; 20 starts | p95 295 ms | < 1 s | met | median 290 ms, slowest 296 ms |
| PERF-10 | `chaperone audit verify` on a trail of 1,000,000 events in a local PostgreSQL, from starting the command to its exit | 26 s | — | recorded | 38,450 events per second; the trail was found intact |
| PERF-11a | Redaction of 1,048,587 bytes of arguments that are one string, with the default `audit.max_arg_bytes` (8,192) | median 241 µs | — | recorded | median 241 µs, p95 346 µs, p99 347 µs, slowest 347 µs, over 30 runs |
| PERF-11b | Redaction of 1,048,617 bytes of arguments that are many small records, with the default `audit.max_arg_bytes` (8,192) | median 1.51 ms | — | recorded | median 1.51 ms, p95 2.61 ms, p99 2.98 ms, slowest 2.98 ms, over 30 runs |
| PERF-11c | Redaction of 1,048,587 bytes of arguments that are one string, with `audit.max_arg_bytes` raised to 2 MiB, so that nothing is cut and every string is searched | median 81.9 ms | — | recorded | median 81.9 ms, p95 84 ms, p99 91.1 ms, slowest 91.1 ms, over 30 runs |
| PERF-11d | Redaction of 1,048,617 bytes of arguments that are many small records, with `audit.max_arg_bytes` raised to 2 MiB, so that nothing is cut and every string is searched | median 121 ms | — | recorded | median 121 ms, p95 122 ms, p99 122 ms, slowest 122 ms, over 30 runs |
| PERF-12a | Canonical JSON of 1,048,587 bytes of arguments that are one string | median 1.59 ms | — | recorded | median 1.59 ms, p95 1.67 ms, p99 4.07 ms, slowest 4.07 ms, over 30 runs. The fingerprint of the same call (canonical JSON, then SHA-256): median 4.34 ms |
| PERF-12b | Canonical JSON of 1,048,617 bytes of arguments that are many small records | median 21.2 ms | — | recorded | median 21.2 ms, p95 24.6 ms, p99 25.6 ms, slowest 25.6 ms, over 30 runs. The fingerprint of the same call (canonical JSON, then SHA-256): median 23.8 ms |
| PERF-13 | Reading a policy of 500 rules, each with a pattern (95,320 bytes), as the gateway does at its start and whenever the file changes | median 62.6 ms | — | recorded | median 62.6 ms, p95 85.3 ms, p99 89.1 ms, slowest 89.1 ms, over 30 runs. Nothing else runs in the gateway meanwhile |

<!-- results:end -->

## Targets that were missed

### Policy evaluation when every rule works on a long argument (PERF-01c)

The target is an evaluation in under a millisecond at the 95th percentile, with 100 rules and
10 KB of arguments. It is met when the rules are about other tools (PERF-01a) or compare short
arguments (PERF-01b): in both, the only expensive step is the last rule, which normalizes the
10,000-character statement once and searches it, and that one step is most of the time
measured.

It is missed, by a factor of more than thirty, when each of the 100 rules normalizes that
statement and searches it (PERF-01c). The evaluator keeps nothing from one rule to the next:
a policy whose rules all start with the same `arg` and the same `normalize` list does the
same normalization once per rule. The cost is the number of such rules the call reaches,
times the length of the argument, and PERF-02b is the same policy with 500 rules and no
match. Rules that are not about the tool called cost nothing, and a rule is only reached when
every rule before it did not match.

What this means for a policy: a handful of rules on a statement of a few hundred characters is
far below anything measurable here; a long list of pattern rules on arguments of many
kilobytes adds tens of milliseconds to each call, before the call is recorded. The evaluation
is still bounded: the patterns run in linear time and a string longer than 262,144 characters
is not searched at all, so no argument makes one evaluation take arbitrarily long.

### Memory after many calls (PERF-08b, PERF-08e)

The target is less than 120 MiB, at rest and after 100,000 calls, with no growth. At rest the
process is under it (PERF-08a, PERF-08d). After the calls it is not, with either store.

This is memory that Node.js has not given back, not memory the gateway keeps. With the heap
limited to 48 MiB (PERF-08c) the same 100,000 calls go through, which they could not if each
call left something behind, and the readings level off within the first half. Without a
limit, Node.js lets the heap grow for as long as the machine has memory to spare, because
collecting less often is cheaper; the readings climb in steps and level off. A separate run of
500,000 calls with the `memory` store, made once with the same benchmark and not part of the
table, stayed between 248 and 251 MiB over its second half.

Even with the small heap the process ends above the target. About 90 MiB are there before the
first call: the Node.js runtime and the code it has loaded. With the `memory` store the
gateway also keeps its last 10,000 audit events, by design.

What this means for a deployment: one gateway runs per client connection, so a machine with
many connections should count on 200 to 250 MiB for each unless Node.js is started with a
smaller heap (`NODE_OPTIONS=--max-old-space-size=48` in the gateway's environment), which costs
more frequent collections. The number was measured, not the cost of those collections.

## Reading the other numbers

- **Relayed messages (PERF-03).** Everything that is not a tool call or a tool list goes
  through as the line that came in. What is added is reading the line, parsing it once to
  classify it, and writing it, in a second process.
- **Allowed calls (PERF-04, PERF-05).** On top of the relay, a call is evaluated against the
  policy, fingerprinted, redacted and recorded twice: the decision before the call is
  forwarded, the outcome after the answer. With PostgreSQL each of the two records is a
  transaction of its own that takes a lock, reads the last hash of the trail and inserts.
  The first one is on the path of the call; the second is written after the client has its
  answer.
- **Calls per second (PERF-06, PERF-07).** The gateway reads nothing further from its client
  while a decision is being recorded, so calls are recorded one after the other whatever the
  client sends at once. With PostgreSQL the appends of every gateway that shares the database
  are serialized by the lock that keeps the hash chain whole: four gateways together record
  about as many events per second as one does. The trail, not the gateway, is the bound.
- **Start (PERF-09).** Most of it is Node.js starting and loading the code. The server the
  gateway starts is not waited for.
- **`audit verify` (PERF-10).** The command reads the trail in pages of 500 events and
  recomputes every hash. The time grows with the number of events.
- **Redaction (PERF-11).** With the default `audit.max_arg_bytes`, a string longer than the
  limit is cut without being searched, so large arguments cost little. Raising the limit
  above the size of the arguments makes every string searched for every pattern, on the path
  of the call.
- **Canonical JSON (PERF-12).** Computed once per call, for the fingerprint, on the arguments
  as they were evaluated. Many small values cost more than one large string of the same size.
- **Policy load (PERF-13).** Reading the policy file is synchronous: while a changed file is
  being read, the gateway relays nothing.

## Method

- **What runs.** The build in `dist/`, started with `node dist/cli/bin.js run` as a client
  would start it, with a configuration file and a policy file, logging at its default level
  to a standard error stream that is read and discarded. The server behind it is a scripted
  stand-in (`test/fixtures/fake-upstream.ts`), a Node.js process that answers each request at
  once with a fixed result. The client is the benchmark process. All of them, and PostgreSQL
  when it is used, run on the one machine and share its processors.
- **Time added (PERF-03 to PERF-05).** The same request is timed, from writing it to reading
  its answer, against the server alone and through the gateway, one request at a time. The
  two are measured in ten alternating rounds after a warm-up that is thrown away, so that
  whatever else the machine is doing falls on both alike. The time added at the 95th
  percentile is the 95th percentile through the gateway minus the 95th percentile against the
  server alone; the medians are compared the same way.
- **The call.** `tools/call` for a tool named `query` with a short `SELECT` statement,
  allowed by a rule with two conditions that normalize the statement and search it, in a
  policy of two rules. The relayed message is `ping`, after an `initialize` handshake.
- **Calls per second (PERF-06, PERF-07).** The calls are written with at most 32 unanswered
  at a time per gateway, and the time to the last answer is taken. For PERF-07 the events are
  counted in the database.
- **Memory (PERF-08).** The resident set size of the gateway process as `ps` reports it,
  read after the first call and then ten times at equal intervals. It counts everything the
  process holds, including the Node.js runtime. Growth is the slope of a line fitted to the
  second half of the readings, and counts when it is above one percent of the last reading.
- **Start (PERF-09).** From starting the process to the record, on its standard error
  stream, that says the gateway has started: the configuration and the policy are loaded, the
  store is open and its schema checked, and the server process has been started.
- **`audit verify` (PERF-10).** The trail is written in bulk, many rows per statement, with
  the hashes computed by the store's own function, as the events of allowed calls: appending
  a million events one by one would take longer than everything else together. The command
  is then run as an operator would run it and must report the trail intact.
- **One function (PERF-01, PERF-02, PERF-11 to PERF-13).** The function is loaded from the
  build and called in the benchmark process, each call timed on its own with a monotonic
  clock, after calls that are thrown away.
- **Percentiles.** By the nearest-rank method: the 95th percentile is the smallest measured
  value that 95% of the measured values do not exceed. It is always a value that was
  measured.
- **What the numbers do not show.** A real server answers in milliseconds or seconds, not
  microseconds. A database on another machine adds a network round trip to each of the five
  statements of an append. A call that waits for a human is not measured at all.

## Running them

```sh
npm run test:perf                                       # every measurement, about ten minutes
npm run test:perf -- --only PERF-03,PERF-04             # some of them
npm run test:perf -- --smoke                            # small sizes: only proves they run
npm run test:perf -- --update docs/performance.md       # rewrites the table above
```

The measurements that need a database use the PostgreSQL that `CHAPERONE_TEST_DATABASE_URL`
names, in schemas of their own that they drop, and are reported as not run without it.

The table is the only part of this document that `--update` writes. The two sections after it
are about the run it shows: read them again whenever the table changes.
