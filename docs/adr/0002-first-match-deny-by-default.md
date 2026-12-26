# ADR-0002: First matching rule wins; deny by default

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

A policy is a list of rules, and more than one rule can be about the same call: "a `SELECT` is
allowed", "anything on this tool needs approval", "nothing may touch that table". The gateway
needs one answer per call, so it needs a way to pick among the rules that apply, an answer for
the call no rule is about, and an answer for the call it cannot evaluate at all (an argument
too large to look into, a failure in the evaluation itself).

The person who has to predict the answer is an administrator reading a YAML file, often while
deciding whether a change is safe to make. The party that benefits from a surprising answer is
the model on the other side, which chooses the tool name and the arguments.

## Decision

Rules are evaluated in the order of the file, and the first rule that is about the tool and
whose condition is true decides the call. Nothing after it is looked at.

- **No rule decides: the call is denied.** `default: deny` must be written in the file and is
  the only value accepted, so that the file itself says what happens to everything it does not
  mention. The decision is recorded with the rule id `__default__`.
- **The call cannot be evaluated: it is denied, and the evaluation stops there.** A test that
  is indeterminate, or anything that throws, ends the evaluation with the rule id `__error__`.
  The rule in question is never passed over to try the next one.
- **Three-valued tests, two-valued rules.** A test is true, false or indeterminate. False and
  indeterminate are different things: a false condition means "this rule is not about this
  call, try the next"; an indeterminate one means "nothing is known about this call".
- **Conditions short-circuit, like rules do.** `all` stops at its first false condition and
  `any` at its first true one, so a condition that is not needed for the answer is not
  evaluated and cannot make the call indeterminate. A rule about another tool is not
  evaluated either.
- **The evaluation is a pure function** of the policy file and the call. It reads no clock, no
  environment and no state left by an earlier call.

## Alternatives considered

**Deny overrides: evaluate every rule and let any `deny` win.** The order of the file stops
mattering, which sounds safer. It was not chosen because exceptions become impossible to
write: "deny writes, except to the scratch table" needs an allow that beats a deny, which
brings back either ordering or priorities. With three actions the question also has no obvious
answer for `require_approval` against `allow`. And every rule would be evaluated on every
call, so a single rule with an expensive or indeterminate test would affect calls it has
nothing to do with.

**Most specific rule wins.** Familiar from CSS and some firewalls. "More specific" has no
definition for arbitrary conditions over arguments (is a pattern more specific than a length
bound?), and whatever definition is chosen, the administrator has to compute it in their head.

**Explicit priorities.** A number per rule. It is ordering with an extra step, and two rules
with the same number need a tie-break anyway.

**A configurable default (`default: allow`).** Convenient for trying the gateway out. Not
offered: a policy that allows what it does not mention fails open on every tool the upstream
adds later and on every spelling the administrator did not think of. An administrator who
wants that can write a final `tool: "*"` rule with `action: allow`, which at least says so in
the file, where a reviewer and a linter can see it.

**Skip a rule that cannot be evaluated and go on.** This looks more available: one odd
argument does not block the call. It is the dangerous choice. The usual shape of a policy is
narrow denials or approvals first and a broader allowance after them; if an oversized argument
made the denial "not match", the call would fall through to the allowance. Whoever sends the
call controls the size of its arguments, so skipping would hand them a way to switch rules
off.

**Treat an indeterminate test as false.** The same problem by another route, and worse under
`not`: a test that cannot be evaluated would become true once negated.

**Evaluate every condition, without short-circuit.** Then an indeterminate test anywhere in a
rule denies the call, even when the answer does not depend on it. It is stricter, and it was
not chosen because it is not how the rest of the evaluation works: rules after the deciding
one are not evaluated either, and an administrator can use the order to put a cheap, decisive
test first. What the evaluated conditions say is never contradicted by one that was skipped.

## Consequences

- An administrator can read a policy from the top and stop at the first rule that applies.
  The evaluator can explain a decision as exactly that walk: each rule it looked at, in order,
  and what each condition came to.
- Order is meaning. Moving a rule can change decisions, and a broad rule placed early hides
  everything after it. Rules that can never be reached are something a linter has to report.
- `allow` rules have to be narrow, and the default does the rest. A test on a missing argument
  is false, negated operators included, so "allow unless the argument contains X" does not
  allow a call that leaves the argument out.
- `__error__` is a denial caused by where the evaluation stopped, not by what the rule says.
  Removing or reordering the rule that could not be evaluated can change the decision, so an
  `__error__` in the audit trail is a reason to look at the policy and at the call, not a
  finding that the call was forbidden.
- A model can get a call denied by making it impossible to evaluate. That is a denial of its
  own request and nothing more.
- A legitimate call with a very large argument is denied when a rule ahead of the one that
  would allow it looks into that argument. The limits are documented, and the order of rules
  and of conditions is the tool for dealing with it.
