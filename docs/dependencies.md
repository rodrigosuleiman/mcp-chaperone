# Dependencies

Every runtime dependency is listed here with the reason it exists and what was considered
instead. A dependency that is not listed here does not get merged.

## Runtime

| Package     | Why                                                                                                                                                                                                                                                          | Considered instead                                                                                                                                                                                                               |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `yaml`      | Parses the configuration and policy files. Keeps the position of every node, which is what lets an error name the line and column of the key it is about, and exposes anchors, aliases and tags so that they can be bounded or refused.                      | `js-yaml`: no node positions after parsing, so validation errors could not point into the file. JSON or TOML for configuration: no comments (JSON), and policies read better as YAML; one format for both files.                 |
| `zod`       | Validates the configuration and the shape of the policy file strictly (an unknown key is an error) and applies defaults, with a typed result. Its issue codes and paths are used; its message texts are not, so that no error repeats a value from the file. | Hand-written validation: more code to get wrong for the same checks, and the policy file will need the same machinery. `ajv` with JSON Schema: no inferred types, and defaults and cross-field checks are more awkward.          |
| `commander` | Parses the command line: commands, options and generated help. Its own error texts, which repeat the offending argument, are suppressed and replaced by a fixed message.                                                                                     | `node:util` `parseArgs`: no commands and no help text, which would have to be written and kept in sync by hand as the command list grows. `yargs`: larger, with more behavior to switch off.                                     |
| `pino`      | Structured logs, one JSON object per line, written only to stderr. It serializes safely (a value can never break out of its line) and filters by level cheaply.                                                                                              | `console.error` with `JSON.stringify`: workable for a handful of call sites, but levels, child loggers per component and safe serialization would be reimplemented. `winston`: heavier, and oriented to formats not needed here. |

## Development

Development dependencies are pinned to exact versions and never ship in the published package.

| Package                  | Why                                                                                         |
| ------------------------ | ------------------------------------------------------------------------------------------- |
| `typescript`             | Compiler and type checker. Held at 6.0.x, the newest line supported by `typescript-eslint`. |
| `@types/node`            | Node.js type definitions, matching the minimum supported major.                             |
| `vitest`                 | Test runner.                                                                                |
| `@vitest/coverage-v8`    | Coverage with the thresholds that gate the build.                                           |
| `fast-check`             | Property-based testing.                                                                     |
| `eslint`, `@eslint/js`   | Linting.                                                                                    |
| `typescript-eslint`      | Type-aware lint rules (strict preset).                                                      |
| `eslint-config-prettier` | Turns off lint rules that conflict with the formatter.                                      |
| `prettier`               | Formatting, checked as part of linting.                                                     |

The official MCP SDKs are used by the end-to-end tests only, to put a real client and a real
server on either side of the compiled gateway. The gateway itself never imports them (see
[ADR-0001](adr/0001-message-level-proxy.md)).

| Package                                                        | Why                                                                                       |
| -------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `@modelcontextprotocol/sdk` (1.x)                              | Client and server of the legacy era (`initialize` handshake) for the end-to-end tests.    |
| `@modelcontextprotocol/client`, `@modelcontextprotocol/server` | Client and server of the modern era (`2026-07-28`), and the client's version negotiation. |
