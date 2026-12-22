# Dependencies

Every runtime dependency is listed here with the reason it exists and what was considered
instead. A dependency that is not listed here does not get merged.

## Runtime

None yet.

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
