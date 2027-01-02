# Policy reference

The policy is the file that says which tool calls go through. This page is everything about
it: the format, how a call is decided, every operator and normalizer, what the client sees of
the list of tools, how the file is reloaded, and the two commands that check it.

Three policies to start from are in [`examples/policies`](../examples/policies):
`postgres-readonly.yaml`, `filesystem-sandbox.yaml` and `github.yaml`. They match patterns and
are examples, not guarantees: what they are known to get wrong is in the
[known limitations](limitations.md).

## Policy file

The policy is a YAML file of ordered rules. `default: deny` is required and is the only default
there is: what no rule allows does not pass.

```yaml
version: 1
default: deny

rules:
  - id: read-only-sql # unique; a-z, 0-9 and -
    tool: query # a name, a glob (* and ?) or a list of them
    when:
      all:
        - arg: sql
          normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
          matches: '^select\s'
        - arg: sql
          normalize: [strip_sql_comments]
          not_contains: ";"
    action: allow

  - id: writes-need-approval
    tool: query
    when:
      arg: sql
      normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
      matches: '^(insert|update|delete)\s'
    action: require_approval
    approval:
      reason: Data modification requires sign-off.

  - id: no-ddl
    tool: query
    action: deny
    message: Schema changes are not allowed through the agent.
```

- **How a call is decided.** Rules are tried in the order of the file. The first rule that is
  about the tool and whose `when` is true decides the call, and no rule after it is looked at:
  put the narrow rules first. A rule without `when` decides every call of its tools. A call
  that no rule decides is denied.
  - `tool` is a name, a glob or a list of them. Names are compared exactly: case matters and
    nothing is trimmed or normalized. In a glob, `*` stands for any run of characters, the
    empty one included, and `?` for exactly one character. There are no classes, no escapes
    and no negation, and `.`, `+`, `[` and the like are plain characters.
  - `all` is true when every condition is, `any` when at least one is, `not` when its
    condition is false. Conditions are evaluated in the order written, and `all` and `any`
    stop at the first one that settles them.
  - **A call that cannot be evaluated is denied.** When a test of the rule being tried is
    indeterminate (see below) or anything fails, the evaluation stops and the call is denied.
    The rule is never skipped in favor of a later one, which might allow the call. A rule
    about another tool is not evaluated at all.
  - Every decision names what made it: the id of the rule, `__default__` when no rule decided,
    or `__error__` when the call could not be evaluated. No rule can take those ids.
    `__error__` means "denied because of where the evaluation stopped", not "denied by that
    rule": without the rule, the next one would have had its say.
  - The call is also denied with `__error__` when its arguments are not an object (absent
    arguments and `null` are evaluated like `{}`) or when the tool name is longer than 1,024
    UTF-16 code units.
  - A `require_approval` rule may set `approval.wait_seconds`, which replaces the configured
    `approval.wait_seconds` for calls it decides (`0` included), `approval.reason` and
    `approval.approvers`.
  - The evaluation is a pure function of the policy file and the call: the same file and the
    same call always give the same decision, and neither is changed
    ([ADR-0002](adr/0002-first-match-deny-by-default.md)).
- A condition is `all`, `any`, `not`, or a test on one argument: `arg`, optionally `normalize`,
  and exactly one operator among `equals`, `not_equals`, `in`, `not_in`, `matches`,
  `not_matches` (with optional `flags`: `i`, `m`, `s`), `contains`, `not_contains`,
  `starts_with`, `ends_with`, `gt`, `gte`, `lt`, `lte`, `exists`, `type`, `max_length` and
  `min_length`.
- `arg` is a path into the arguments of the call: keys separated by dots, `[n]` for the element
  at index `n` and `[*]` for every element, as in `sql`, `options.dry_run`, `files[0].path` and
  `files[*].path`. A key that holds a dot, a bracket, a double quote, a backslash, white space
  or a control character, or that is empty, is written between double quotes
  (`headers."x.custom"`), where `\"` and `\\` stand for a quote and a backslash. Keys are
  matched exactly: case and Unicode form matter. Only the data of the call is ever read:
  `__proto__`, `constructor` and `toString` are keys like any other, and nothing is taken from
  a prototype. A key does not reach into a list and an index does not reach into a mapping. A
  path has at most 16 segments, counting each key, index and wildcard.
- A test is about the value its path leads to, and nothing is ever converted: `1` is not `"1"`,
  `0` is not `false`, and `""` is not `null`.

  | Operator                   | Value it takes | Satisfied when                                    |
  | -------------------------- | -------------- | ------------------------------------------------- |
  | `equals`, `not_equals`     | any            | it is (or is not) deeply equal to the operand     |
  | `in`, `not_in`             | any            | it is equal to some item of the list (or to none) |
  | `matches`, `not_matches`   | string         | the pattern is (or is not) found in it            |
  | `contains`, `not_contains` | string or list | the substring, or an equal item, is (not) there   |
  | `starts_with`, `ends_with` | string         | it has the prefix or the suffix                   |
  | `gt`, `gte`, `lt`, `lte`   | number         | the comparison holds                              |
  | `max_length`, `min_length` | string or list | its length is within the bound                    |
  | `type`                     | any            | its JSON type is the one named                    |
  | `exists`                   | none           | `true`: the path resolves; `false`: it does not   |

  Objects are equal when they have the same keys and values in any order; lists when they have
  the same items in the same order. A string is measured in Unicode code points, a list in
  items. `contains` looks for a substring only when the value and the operand are both strings,
  and compares the items of a list whole.

- `matches` and `not_matches` take a regular expression in the
  [RE2 syntax](https://github.com/google/re2/wiki/Syntax), matched in time linear in the length
  of the text: the pattern is yours, but the text is chosen by the model, and no text can make
  a match run away ([ADR-0007](adr/0007-patterns-instead-of-parsers.md)).
  - There is no implicit anchor: `drop` matches anywhere in the string. Use `^` and `$`, which
    mean the start and the end of the whole string.
  - `flags` holds any of `i` (ignore case, by Unicode simple case folding: `é` matches `É`, but
    `ß` does not match `SS`), `m` (`^` and `$` also match at every line feed) and `s` (`.` also
    matches a line feed).
  - Lookahead, lookbehind and backreferences do not exist in this syntax. A pattern that uses
    one, or that is malformed, rejects the policy file when it is loaded. Write a negative
    lookahead as a separate test under `not`.
  - `\s`, `\d`, `\w` and `\b` are ASCII only. A no-break space or an em space is **not** `\s`:
    to treat Unicode spaces as white space, normalize with `collapse_whitespace` first, which
    turns every one of them into a plain space, or name them (`[\s\p{Z}]`). Unicode classes such as
    `\p{L}` and `\p{Greek}` work, and a character outside the Basic Multilingual Plane is one
    character.
  - A pattern has at most 1,000 characters and may compile to at most 2,000 instructions,
    which only large counted repetitions such as `(\w+\s*){1,1000}` exceed. Patterns are
    compiled once, when the file is loaded.
- `normalize` lists normalizers, applied in order to a copy of the argument before the test.
  The argument itself is never changed: what is forwarded is what was received. Normalizers
  take strings only; on any other value the test is false, negated operators included. The
  one operator that ignores `normalize` is `exists`, which is about the path and not about
  the value.

  | Normalizer            | What it does                                                                     |
  | --------------------- | -------------------------------------------------------------------------------- |
  | `trim`                | removes white space at both ends                                                 |
  | `lower`               | lower case by the Unicode rules, the same in every locale                        |
  | `collapse_whitespace` | turns every run of white space into one space                                    |
  | `nfkc`                | Unicode compatibility normalization: `ｓｅｌｅｃｔ` becomes `select`             |
  | `strip_sql_comments`  | removes `--` and `/* */` comments, leaving quoted text alone                     |
  | `path`                | `\` becomes `/`, then `//`, `.` and `..` are resolved, without touching the disk |
  | `url_decode`          | one pass of percent-decoding; an invalid sequence makes the test false           |
  - White space is every character with the Unicode `White_Space` property (no-break space, em
    space, ideographic space, line and paragraph separators, vertical tab, U+0085 and the
    rest) and U+FEFF. Zero-width characters such as U+200B are not white space.
  - `lower` turns `İ` (U+0130) into `i` followed by a combining dot (U+0307), and leaves `ß` as
    it is.
  - `nfkc` also composes a letter with its combining mark and turns Unicode spaces and
    fullwidth punctuation into their ASCII forms. It does **not** make look-alikes equal: a
    Cyrillic `а` stays different from a Latin `a`. Put it first, so that the normalizers after
    it see the plain characters.
  - `strip_sql_comments` follows the lexical rules of PostgreSQL: `--` runs to the end of the
    line, block comments nest, and nothing is a comment inside `'...'`, `"..."` or a
    dollar-quoted string (`$$...$$`, `$tag$...$tag$`). An unterminated comment is removed up to
    the end; an unterminated string is kept up to the end.
    - A comment is replaced by nothing, not by a space: `DE/**/LETE` becomes `DELETE` and
      `SELECT/**/1` becomes `SELECT1`. So pair it with a pattern that asks for white space,
      such as `^select\s`. The exception is a comment between two characters that would mean
      something else joined than apart (`-/**/-`, `/` and `*`, the parts of a `$tag$`): it
      leaves one space, so that the result never holds a comment that was not in the text.
      The same goes for a comment right before an `E` that opens an escape string, or
      between that `E` and its quote.
    - Strings are read as PostgreSQL reads them by default
      (`standard_conforming_strings = on`). In `'...'` a backslash is an ordinary character:
      `'\'` is a whole string, and in `SELECT '\'; DE/**/LETE FROM users` the comment is
      code and is removed. In `E'...'` a backslash takes the character after it: `E'\''` is
      a whole string and `E'\'` is not. **A server with `standard_conforming_strings = off`
      reads a backslash as an escape in every string, ends some strings elsewhere, and can
      run text that this normalizer took for a comment. Do not rely on it for such a
      server.**
    - Where it cannot tell what the text means, it stops and keeps the rest of the text as
      it is, comments included: at a backslash in a string that follows an `E` glued to a
      number or a dollar sign (`1e'...'`, which older servers read as an escape string and
      newer ones reject) and at a `$tag$` glued to a letter, a digit, an underscore or a
      dollar sign. That is the cautious side for an `allow` rule, which then sees more than
      the server runs. It is not for a `deny` or `require_approval` rule that looks for a
      word: a comment left in can split the word or hide what follows it. Such rules are a
      second line; the first is an `allow` rule narrow enough that this text does not pass.
    - It is not an SQL parser, and other servers read comments differently: MySQL does not
      nest block comments, runs the text inside `/*! ... */`, and has `#` comments and
      backslash escapes in every string. Do not rely on it for a server that is not
      PostgreSQL.
  - `path` works on the text alone: it does not resolve symbolic links and knows nothing of
    the directory the server runs in. A `..` with nothing left to go up from stays, at the
    root too (`/a/../../etc` becomes `/../etc`), so the result does not look like a path inside
    any directory. A final slash is kept when there was one; the empty string stays empty, and
    a relative path with nothing left becomes `.`. Only `.` and `..` are special: `...`, `. `
    and Unicode dots are names like any other.
  - `url_decode` decodes once: `%252e` becomes `%2e`, not `.`. `+` stays a plus sign. The
    bytes are read as UTF-8, and a `%` without two hexadecimal digits or bytes that are not
    well-formed UTF-8 (an overlong encoding of `.` included) make the test false. A server
    that decodes twice sees something the policy did not.
  - Order matters: `[url_decode, path]` resolves an encoded `..`, `[path, url_decode]` does
    not.

- **A test is false when its path does not resolve, or when the value has a type the operator
  does not take, and that includes the negated operators.** `not_contains: ";"` is false when
  the argument is missing or is a number. The only test that is true of a missing argument is
  `exists: false`. So write `allow` rules narrowly and let the default deny the rest, and use
  `exists: false` to deny a call for leaving a field out.
- With `[*]` a test is true when **some** element satisfies it. That holds for the negated
  operators too: `files[*].path` with `not_equals: /tmp` is true when some path is not `/tmp`,
  not when none is. To say "no element is `/tmp`", wrap the positive test in `not`.
- A test whose answer cannot be established is indeterminate, never true or false: that is a
  string of more than 262,144 UTF-16 code units given to `contains`, `not_contains`, `matches`
  or `not_matches`, even as one element among many; a string of more than 262,144 code units
  given to a normalizer or produced by one; or more than 30 combining marks in a row given to
  `nfkc`, which no text of a real language has and which would take normalization a very
  long time. An indeterminate test denies the call with `__error__`; the evaluation never
  moves on to the next rule. With a wildcard, one such element is enough, even when another
  element satisfies the test.
- The file is validated strictly by `run` and `validate` before anything starts. An unknown key,
  operator or normalizer, a duplicate rule id, an operator given the wrong kind of value, a
  pattern that is invalid or needs backtracking, a malformed argument path, or `message` outside
  a `deny` rule rejects the whole file; nothing is ignored and nothing falls back to a more
  permissive reading. Errors name the file, line, column and rule, and never repeat a value.
- Limits: 500 rules, conditions nested 8 levels deep, paths of 16 segments, patterns of 1,000
  characters and 2,000 compiled instructions, messages of 500 characters, an approval wait of at
  most 86,400 seconds (one day), tool names of 1,024 UTF-16 code units. The wildcards of one path go through at most 10,000 elements of
  a call's arguments; above that the path is not resolved and the result is indeterminate.
- A call that matches a `require_approval` rule is [held while a human is asked](tool-calls.md#calls-that-require-approval).
  With `store.driver: memory` there is nowhere to keep an approval, and the call is denied
  with the text `approvals require the postgres store`.

### Every key of the file

| Key                             | Required | What it is                                                                                        |
| ------------------------------- | -------- | ------------------------------------------------------------------------------------------------- |
| `version`                       | yes      | always `1`                                                                                        |
| `default`                       | yes      | always `deny`                                                                                     |
| `settings.hide_denied_tools`    | no       | `true` by default: see [What the client sees of `tools/list`](#what-the-client-sees-of-toolslist) |
| `rules`                         | yes      | the list of rules, in the order they are tried; at most 500                                       |
| `rules[].id`                    | yes      | unique in the file; `a-z`, `0-9` and `-`; it is what denials, logs and the audit trail name       |
| `rules[].description`           | no       | text for whoever reads the file; the gateway never uses it                                        |
| `rules[].tool`                  | yes      | a tool name, a glob, or a list of them                                                            |
| `rules[].when`                  | no       | the condition on the arguments; without it the rule decides every call of its tools               |
| `rules[].action`                | yes      | `allow`, `deny` or `require_approval`                                                             |
| `rules[].message`               | no       | in a `deny` rule only: what the client is told, after the fixed wording; at most 500 characters   |
| `rules[].approval.reason`       | no       | in a `require_approval` rule: shown to the reviewer                                               |
| `rules[].approval.approvers`    | no       | the names of the approvers who may decide; without it, every approver; at most 1,000 names        |
| `rules[].approval.wait_seconds` | no       | how long the call is held, instead of the configured `approval.wait_seconds`; 0 to 86,400         |

A key that is not in this table, and an operator or a normalizer that is not in the tables
above, rejects the file.

## Writing rules that hold

What the sections above imply for someone writing a policy, in one place:

- **Allow narrowly and let the default deny the rest.** A test is false when the argument is
  missing or has another type, negated tests included, so an `allow` rule whose tests must
  all hold fails safe. A rule that denies "when the field is missing" needs `exists: false`.
  `chaperone policy lint` warns where a false test is the permissive side.
- **Normalize before you match.** A pattern sees the text as the model wrote it unless the
  test says otherwise: comments, mixed case, full-width letters and Unicode spaces are all
  there. `\s` is ASCII, so use `collapse_whitespace` first.
- **Anchor patterns that allow.** `select` is found in `drop table x; -- select`. Use `^`
  and `$`.
- **Say it about every element of a list.** `files[*].path` asks whether _some_ element
  satisfies a test. "No element is outside" is `not` around "some element is outside", and an
  element that is not text, or that cannot be normalized, satisfies neither: exclude those
  too. The list rule of `filesystem-sandbox.yaml` shows what that takes.
- **Keep `url_decode` in tests that must hold for a call to go through.** An invalid
  percent-encoding makes its test false: in a rule that allows, that denies; in a rule that
  denies, the call moves on to the next rule.
- **Bound what a reviewer has to read.** The arguments of a held call are kept, and shown to
  the reviewer, only up to `audit.max_arg_bytes` of JSON (8,192 by default); past that the
  reviewer sees a marker in place of what was cut and can still approve. A `max_length` test
  in the `require_approval` rule, with a `deny` rule after it for what is longer, keeps the
  argument short enough to be shown whole: 1,000 characters are at most 6,000 bytes of JSON,
  however they are written. Every argument of the call counts toward the limit, so bound
  each one that can be long.

  ```yaml
  - id: short-writes-need-approval
    tool: query
    when:
      all:
        - arg: sql
          normalize: [strip_sql_comments, collapse_whitespace, trim, lower]
          matches: '^(insert|update|delete)\s'
        - arg: sql
          max_length: 1000
    action: require_approval

  - id: nothing-else
    tool: query
    action: deny
    message: Only short data changes can be sent for approval.
  ```

- **Close the set of arguments when the server reads names loosely.** The policy evaluates
  the argument it names; a server whose JSON parser ignores case may read `SQL` where the
  policy read `sql`. Deny the other spellings by name for such a server.
- **Letters of another script that look like Latin ones are not folded.** `nfkc` folds
  compatibility forms, not look-alikes: a keyword written with a Cyrillic letter matches no
  pattern, and is denied by whatever denies the rest.
- **Test the policy like code.** A list of `chaperone policy test ... --expect ...` commands
  is a regression test; run it when the file changes.

## What the client sees of `tools/list`

The gateway takes out of the server's answer to `tools/list` every tool the policy denies
outright, so that the model is not offered what it may never use:

| The tool                                                       | In the list |
| -------------------------------------------------------------- | ----------- |
| has no rule about its name                                     | no          |
| has, as the first rule about its name, a `deny` without `when` | no          |
| has, as the first rule about its name, `allow`                 | yes         |
| has, as the first rule about its name, `require_approval`      | yes         |
| has, as the first rule about its name, a rule with `when`      | yes         |

- **Hiding a tool is a convenience, not a control.** What protects a tool is the decision made
  when it is called, which is the same for a tool that was hidden, shown or never listed.
- Only the first rule about the name is looked at, and conditions are not reasoned about: a
  tool whose first rule is a `deny` with `when` stays in the list even when a later rule denies
  everything else.
- The tools that stay keep their order and everything the server said about them, and the rest
  of the result (`nextCursor`, `ttlMs`, `cacheScope`, `_meta`, `resultType`) is passed on. With
  pagination every page is filtered by itself, so a page may reach the client with fewer tools
  than the server sent, or none.
- The answer is written back from what the gateway parsed, so the client reads the list that
  was filtered. As with tool calls, numbers are read as JavaScript numbers: in a tool
  description or schema, an integer beyond 2^53 loses precision and a number too large for a
  double becomes `null`.
- To switch it off, and get the server's answer byte for byte, set in the policy file:

  ```yaml
  settings:
    hide_denied_tools: false
  ```

- The list reaches the client as the server wrote it, with a warning in the log, when the
  result is not an object with a `tools` array, when it holds more than 10,000 tools, or when
  the filtered answer would be longer than `limits.max_message_bytes`. An item of the list
  without a `name` that is a string stays in it, also with a warning. An error response to
  `tools/list` is never touched.
- A name longer than 1,024 UTF-16 code units is hidden: the policy is never asked about one.
- Only the answer to a request whose method is exactly `tools/list` is filtered.

## Changing the policy while the gateway runs

With `policy.watch: true`, which is the default, the gateway reads the policy file again when
it changes. There is nothing to restart and no connection is dropped.

| The file, when it is read again                   | What happens                                                                                                                                |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| is a valid policy with other content              | it replaces the policy in force, all at once; `policy reloaded` is logged at `info` with the hashes of the old and the new policy           |
| is not a valid policy, cannot be read, or is gone | **nothing changes**: the policy in force stays in force, and an error is logged with what is wrong, as `chaperone validate` would report it |
| holds, byte for byte, the policy already in force | nothing happens                                                                                                                             |

- **A file that is rejected never loosens or removes the policy.** There is no state in which
  the gateway runs without a policy or with part of one: every tool call and every tool list
  is decided with one whole policy, the last valid one that was read.
- The new policy decides the tool calls that arrive after it was loaded, and the next
  `tools/list` answer. A call that was already decided is not decided again: one that was
  forwarded is answered by the server as usual, even when the new policy would have denied it.
  Every decision in the log carries the hash of the policy that made it.
- Changes are collected: the file is read once its directory has been quiet for 250 ms, and at
  the latest two seconds after a change, so a burst of writes costs one read and something that
  keeps writing next to the policy file cannot put a stricter policy off for longer than that.
- What is watched is the directory of the file. Saving in place, writing a new file and
  renaming it over the old one, deleting the file and creating it again, and repointing a
  symbolic link in that directory are all picked up. A change to a file in another directory
  that a symbolic link points to is not, and neither is anything after the directory itself
  was removed or replaced: restart the gateway in those cases.
- A rejected file is reported once. Fix it and save: the error is not repeated while the same
  broken file is read again, and the next valid file is loaded as usual.
- If the directory cannot be watched when the gateway starts, `run` exits with code `1` instead
  of running with a policy that would silently stop following the file. If watching stops
  working later, an error is logged and the policy in force stays in force until the gateway
  is restarted.
- `policy.watch: false` switches all of this off: the policy read at startup is used until the
  gateway exits.
- Changes to the configuration file are never picked up; only the policy file is watched.

## Checking a policy

Two commands read a policy file and nothing else. Neither needs a configuration file, starts
the upstream or runs a tool. Both accept `--config`, as every command does, and do not read
the file it names.

```sh
chaperone policy lint policy.yaml
chaperone policy test policy.yaml --tool query --args '{"sql": "DELETE FROM users"}' --explain
```

`policy lint` prints one line per warning, as `file:line: warning: rule <id>: ... [code]`, and
exits `0` with or without warnings (`78` when the file is not a valid policy). Warnings are
about rules that are valid but probably not what was meant. They never keep a policy from
being loaded, and a policy without warnings is not thereby a safe one.

| Code                        | What it reports                                                                                                                                    |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unreachable_rule`          | the rule never decides a call: rules without `when` that come first already decide every tool it names                                             |
| `allow_without_condition`   | an `allow` rule without `when`, which allows every call of its tools whatever the arguments                                                        |
| `allow_any_tool`            | an `allow` rule whose `tool` is `*`                                                                                                                |
| `unanchored_match`          | in an `allow` rule, a pattern that has to be found and may be found anywhere in the text                                                           |
| `no_normalizer`             | in an `allow` rule, a test that looks into a string (`matches`, `contains`, `starts_with`, `ends_with` and the negated ones) without `normalize`   |
| `negated_without_exists`    | a negated operator, which is false when the argument is missing, where false lets the call go on, in a rule with no `exists` test on that argument |
| `url_decode_fails_open`     | `url_decode`, which makes the test false for an invalid percent-encoding, where false lets the call go on                                          |
| `unreachable_check_skipped` | the policy names too many long tool patterns for the first check to be made from that rule on                                                      |

- "Where false lets the call go on" is a `deny` or `require_approval` rule, which a false test
  keeps from matching so that the call moves on to the rules after it, and an `allow` rule
  when the test is under `not`. A false test in an `allow` rule that is not under `not` only
  keeps the call from being allowed, and is not reported.
- A pattern counts as anchored when each of its top-level alternatives starts with `^` or `\A`
  or ends with `$` or `\z`. With the `m` flag only `\A` and `\z` count, because `^` and `$`
  then match at every line. The pattern is read as text: an anchor inside a group
  (`(^a|^b)`) is not seen and is reported.
- `unreachable_rule` is only reported when it is certain. A rule that is covered in a way the
  comparison of globs does not see (`*a*` after `?*`) is not reported.

`policy test` evaluates one call exactly as the gateway will and prints the decision, the rule
that made it (`__default__` when no rule decided, `__error__` when the call could not be
evaluated) and the hash of the policy file. With `--explain` it also lists every rule that was
looked at, in order, and what became of each of its conditions. For the policy at the
top of this page:

```text
decision: require_approval
rule: writes-need-approval (line 17)
approval reason: Data modification requires sign-off.
policy: f759549cbb8f713c0058110b0e9dcfcf4a0d042405918eb967fbad6738749b46
rules looked at, in order:
  read-only-sql (line 5): condition false
    all: false
      sql matches: false (not satisfied, 1 value)
      sql not_contains: not evaluated
  writes-need-approval (line 17): matched
    sql matches: true (satisfied, 1 value)
```

- `--args` is the JSON text of the arguments. `null` and `{}` are a call without arguments;
  JSON that is not an object is denied with `__error__`, as it would be by the gateway.
- With `--expect allow`, `--expect deny` or `--expect require_approval` the exit code is `0`
  when the decision is the expected one and `1` when it is not, which makes a list of such
  commands a regression test for a policy.
- Exit codes: `0` the call was evaluated, whatever the decision; `1` the decision is not the
  expected one; `64` wrong usage, which includes `--args` that is not JSON; `78` the file is
  not a valid policy.
- Nothing printed repeats the tool name or any part of the arguments, and what comes from
  the policy file is printed with control characters escaped.
