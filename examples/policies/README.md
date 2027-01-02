# Example policies

Policies to start from. Copy one, change it for your server, and check it before you rely on
it:

```sh
chaperone policy lint policy.yaml
chaperone policy test policy.yaml --tool query --args '{"sql": "DELETE FROM users"}' --explain
```

| File                      | For             | What it does                                                                                        |
| ------------------------- | --------------- | --------------------------------------------------------------------------------------------------- |
| `postgres-readonly.yaml`  | a SQL tool      | plain `SELECT` allowed, data changes held for a human decision, everything else denied              |
| `filesystem-sandbox.yaml` | file tools      | reading allowed under `/workspace`, writing there held for a human decision, everything else denied |
| `github.yaml`             | a GitHub server | reading allowed, changes in one organization held for a human decision, everything else denied      |

The first two are the reference policies of the project's
[security suite](../../test/security/README.md), byte for byte: every attack case about SQL
and about file paths runs against them, and what gets past them is listed under
[Known limitations](../../docs/limitations.md). `github.yaml` goes by tool names only and
was not tried against a real server; the file says what it assumes.

They match patterns. They do not parse SQL, and they never touch the disk: each file says at
its top what the real defense is. The format is described in the
[policy reference](../../docs/policy-reference.md).
