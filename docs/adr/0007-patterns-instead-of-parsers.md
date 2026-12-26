# ADR-0007: Linear-time patterns and normalizers instead of parsers

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

A policy has to say things about the arguments of a tool call that are text in some other
language: "this SQL is a plain `SELECT`", "this path is under `/srv/data`", "this command does
not chain another one". The arguments are written by the model, which may have been tricked
into trying to get past the policy, and the policy is written by an administrator who is not
expected to know the grammar of every language a tool accepts.

Two things can go wrong with whatever the policy uses to look into that text. It can be
wrong about the text, so that a call is allowed that should not be. And it can be slow on
purpose-built text, so that one call keeps the gateway busy: the gateway evaluates policy
before it relays anything, so a stalled evaluation stalls the connection.

The usual way to match text, a regular expression engine that backtracks, has the second
problem built in. A pattern as innocent as `(a+)+$` takes time exponential in the length of
the text when the text is chosen for it. The pattern is the administrator's, but the text is
the model's.

## Decision

Conditions match patterns over arguments. They do not parse them.

- `matches` and `not_matches` use the RE2 syntax and an engine that simulates an automaton
  over the text ([`re2js`](https://github.com/le0pard/re2js), a pure JavaScript port of RE2).
  Matching takes time proportional to the length of the text times the size of the compiled
  pattern, for every pattern and every text. Nothing backtracks.
- What cannot be matched that way does not exist in the syntax: lookahead, lookbehind and
  backreferences. A pattern that uses one is refused when the policy file is loaded, with the
  place of the pattern in the file, and so is a pattern that is malformed. A policy never
  loads with a pattern that would be skipped or that would silently never match.
- Both factors of the cost are bounded. A pattern has at most 1,000 characters and may compile
  to at most 2,000 instructions; a longer or larger one is refused at load. A string of more
  than 262,144 UTF-16 code units is not matched at all: the test is indeterminate, which
  denies the call.
- Patterns are compiled once, when the policy is loaded, never per call.
- The JavaScript `RegExp` is not used on anything a policy matches, not even as a fallback.
- Text is prepared for matching by normalizers named in the condition (lower-casing,
  collapsing white space, removing SQL comments, normalizing a path, and so on), which work on
  a copy: what is forwarded is never what was normalized.
- A normalizer is a single pass over the text and is bounded like a pattern: a string of more
  than 262,144 UTF-16 code units, coming in or going out, makes the test indeterminate, and so
  does a run of more than 30 combining marks given to Unicode normalization, whose cost grows
  with the square of the length of such a run.
- A normalizer follows one reading of the text and says which. `strip_sql_comments` scans by
  the lexical rules of one server, PostgreSQL, with its default settings: in `'...'` a
  backslash is an ordinary character, and in `E'...'` it takes the character after it. So
  `SELECT '\'; DE/**/LETE FROM users` has a comment in code, which is removed, and
  `SELECT E'\'; ...` is one unterminated string, which is kept.
- Where the text has no single reading even for that server (a string after an `E` glued to a
  number, which older versions read as an escape string and newer ones reject; a dollar-quote
  delimiter glued to an identifier), the scan stops and leaves the rest of the text as it is,
  comments included. Neither choice is safe for every rule. Removing something the server
  would run hides it from an `allow` rule; leaving a comment in can hide a word from a `deny`
  rule that looks for it. Stopping favors the `allow` rule, because a policy is meant to be a
  narrow allowlist, and the cases left are ones a current server rejects.
- The documentation says what this does not do. A pattern over SQL is not an SQL parser, and a
  policy built on patterns is to be written as a narrow allowlist with everything else denied,
  backed by least privilege in the system behind the tool.

## Alternatives considered

**A real parser per language** (SQL, shell, URLs). It would answer questions a pattern cannot,
such as "which tables does this statement write to". Not chosen for the first version: each
dialect needs its own parser, a parser that disagrees with the real system about one construct
is a bypass that looks like a guarantee, and parsers are a large attack surface fed directly
by the model. It remains possible to add a parsed condition later, next to patterns.

**The built-in `RegExp`, with a timeout.** JavaScript cannot interrupt a match that is
running on its own thread. Running every match in a worker that can be killed adds a message
round trip to every condition, makes evaluation asynchronous and non-deterministic (the same
call could be allowed on a fast machine and denied on a slow one), and still spends the time
until the timeout fires.

**The built-in `RegExp`, with a check that rejects dangerous patterns.** Detecting which
patterns backtrack catastrophically is itself hard, the known detectors have both false
positives and false negatives, and a miss is a denial of service that the model triggers.

**The native RE2 binding (`re2`).** The reference implementation, and faster on some inputs.
Not chosen: it needs a compiler or a prebuilt binary for every platform and Node.js version,
which is a common source of failed installs for a tool that is started with `npx`, and it puts
native code in a process that handles untrusted input.

**Only literal operators** (`contains`, `starts_with`, `equals`). No engine at all, but too
weak for the policies people need: "starts with `select` followed by white space" already
needs alternation or a class.

## Consequences

- No argument can make evaluation take more than a bounded time, and the bound does not depend
  on how the pattern was written. The bound is not small in the worst case: a pattern near the
  instruction limit, built to defeat the engine's fast path, against a string near the length
  limit takes seconds, not milliseconds. Ordinary patterns compile to a few dozen instructions
  and are matched in a single pass.
- Patterns written for another engine may not load. The error names lookahead, lookbehind and
  backreferences when it finds them. Most uses of a negative lookahead are written as a
  separate condition under `not`.
- Some classes mean something narrower than in JavaScript: `\s`, `\d`, `\w` and `\b` are ASCII
  only, so a no-break space is not `\s`. A policy that must treat Unicode spaces as white space
  normalizes the text first (`collapse_whitespace` turns each of them into a plain space) or
  names the class (`[\s\p{Z}]`). With `m`, a line ends at a line
  feed only.
- Case-insensitive matching folds one character to one character. `ß` does not match `SS`.
- Every compiled pattern keeps a cache of automaton states, which the engine bounds; a policy
  with very many patterns uses memory in proportion.
- Removing comments is not parsing. The scan knows one dialect, and a server that reads
  comments or strings differently (block comments that do not nest, comments that are
  executed, backslash escapes in every string, which PostgreSQL itself does with
  `standard_conforming_strings = off`) can be shown text that the policy saw differently.
- An earlier version stopped at every backslash inside single quotes, on the grounds that a
  comment left in could only make a test see more than the server runs. That was wrong for
  rules that deny: with the default settings the string ends at the quote after the
  backslash, the rest is code, and a comment left in it kept a `deny` rule from seeing the
  word it was looking for. The documentation says which dialect, and that the normalizer is not to be
  relied on for another.
- The policy can only be as right as a pattern can be. Known ways around pattern-based
  policies are tracked as cases in the security suite and listed with the limitations of the
  project, not hidden.
- One more runtime dependency, written in JavaScript, with none of its own.
