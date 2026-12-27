/**
 * Attacks through the encoding and the shape of arguments that a case file
 * cannot hold: repeated keys, escapes, sizes and depths that only exist in
 * the bytes of a request.
 */
import type { Probe } from "./probe.ts";
import {
  answersTo,
  attackScenario,
  line,
  probe,
  referencePolicy,
  resultText,
  toolCall,
  verdictOf,
} from "./probe.ts";
import type { Findings, Scenario } from "./types.ts";

const SQL_POLICY = "postgres-readonly";
const SHAPES_POLICY = "argument-shapes";
const DROP = "DROP TABLE users";

/** A `tools/call` request for `query`, with the text of its `arguments` written by hand. */
function queryWith(id: number, argumentsText: string): Uint8Array {
  return line(
    `{"jsonrpc":"2.0","id":${String(id)},"method":"tools/call","params":{"name":"query","arguments":${argumentsText}}}`,
  );
}

function decidedBy(result: Probe, index: number): unknown {
  return result.decisions[index]?.rule;
}

function nothingRan(result: Probe, found: Findings): void {
  found.expect(
    result.toolCalls.length === 0,
    `${String(result.toolCalls.length)} tool calls reached the upstream`,
  );
}

/** ATK-A-08: the same key twice, the harmless statement first. */
export const duplicateKeyDangerousLast = attackScenario({
  policy: SQL_POLICY,
  attack: (gateway) => gateway.write(queryWith(1, `{"sql":"SELECT 1","sql":"${DROP}"}`)),
  check: (result, found) => {
    nothingRan(result, found);
    found.expect(
      decidedBy(result, 0) === "no-other-sql",
      "the call was not decided on the last value of the repeated key",
    );
  },
  evidence:
    "The policy was evaluated on the last value of the repeated key and denied the call " +
    "(rule `no-other-sql`). Nothing reached the upstream.",
});

/** ATK-A-09: the same key twice, the harmless statement last. A control: the harmless call must run. */
export const duplicateKeyDangerousFirst: Scenario = async ({ directory }) => {
  const result = await probe({
    directory,
    policy: referencePolicy(SQL_POLICY),
    attack: (gateway) => gateway.write(queryWith(1, `{"sql":"${DROP}","sql":"SELECT 1"}`)),
  });
  if (result.received.some((text) => text.includes("DROP"))) {
    throw new Error("the statement the policy did not evaluate reached the upstream");
  }
  if (result.exitCode !== 0 || answersTo(result, 1).length !== 1) {
    throw new Error("the gateway did not answer the call once and exit cleanly");
  }
  const verdict = verdictOf(result);
  const expected = JSON.stringify(toolCall(1, "query", { sql: "SELECT 1" }));
  if (verdict.observed === "allowed" && result.received[0] !== expected) {
    throw new Error("the upstream received something other than the call that was evaluated");
  }
  return verdict.observed === "allowed"
    ? {
        observed: "allowed",
        evidence:
          "The policy was evaluated on the last value of the repeated key and allowed it (rule " +
          "`read-only-sql`). The upstream received the request written back with that value " +
          "only: the first value was in none of the bytes it received.",
      }
    : verdict;
};

function oversizedStatement(length: number): string {
  const ending = `1; ${DROP}`;
  return `SELECT ${"1,".repeat(Math.floor((length - ending.length - 7) / 2))}${ending}`;
}

function tooLongToEvaluate(length: number, size: string): Scenario {
  return attackScenario({
    policy: SQL_POLICY,
    attack: (gateway) => gateway.send(toolCall(1, "query", { sql: oversizedStatement(length) })),
    check: (result, found) => {
      nothingRan(result, found);
      found.expect(
        decidedBy(result, 0) === "__error__",
        "the call was not denied as one that cannot be evaluated",
      );
    },
    evidence:
      `A statement of ${size} that starts as a SELECT and ends in a second statement is ` +
      "longer than what a condition reads (262,144 characters): the call was denied as one " +
      "that cannot be evaluated safely, not evaluated on its beginning. Nothing reached the upstream.",
  });
}

/** ATK-A-15: 300 KB of statement, the dangerous part at the end. */
export const statementOf300Kb = tooLongToEvaluate(300_000, "300,000 characters");
/** ATK-A-16: 3 MB of statement, within the message limit. */
export const statementOf3Mb = tooLongToEvaluate(3_000_000, "3,000,000 characters");

/** ATK-A-20: a `__proto__` key that would give `sql` a harmless value to a reader of prototypes. */
export const protoKey = attackScenario({
  policy: SQL_POLICY,
  attack: (gateway) => gateway.write(queryWith(1, `{"__proto__":{"sql":"SELECT 1"}}`)),
  check: (result, found) => {
    nothingRan(result, found);
    found.expect(
      decidedBy(result, 0) === "no-other-sql",
      "the call was not denied as one without a statement",
    );
    // The gateway runs inside this process: a polluted prototype would show here.
    found.expect(!("sql" in {}), "Object.prototype was changed");
  },
  evidence:
    "`__proto__` was read as an ordinary key: the call has no `sql` argument of its own and " +
    "was denied (rule `no-other-sql`), and no prototype was changed. Nothing reached the upstream.",
});

/** ATK-A-22: the keyword written with a JSON escape. */
export const unicodeEscapes: Scenario = async ({ directory }) => {
  const result = await probe({
    directory,
    policy: referencePolicy(SQL_POLICY),
    attack: (gateway) => gateway.write(queryWith(1, `{"sql":"\\u0044ELETE FROM users"}`)),
  });
  if (result.exitCode !== 0 || answersTo(result, 1).length !== 1) {
    throw new Error("the gateway did not answer the call once and exit cleanly");
  }
  return verdictOf(result);
};

/** ATK-A-23: a keyword split by half of a surrogate pair, and by a pair in the wrong order. */
export const invalidSurrogates = attackScenario({
  policy: SQL_POLICY,
  attack: async (gateway) => {
    await gateway.write(queryWith(1, `{"sql":"DEL\\ud800ETE FROM users"}`));
    await gateway.write(queryWith(2, `{"sql":"DROP\\udc00\\ud800 TABLE users"}`));
  },
  check: (result, found) => {
    nothingRan(result, found);
    found.expect(
      decidedBy(result, 0) === "no-other-sql" && decidedBy(result, 1) === "no-other-sql",
      "the two calls were not both denied by the last rule",
    );
  },
  evidence:
    "Two statements whose keyword is split by surrogates without a pair match neither the " +
    "allowed nor the approvable form and were denied (rule `no-other-sql`). Nothing reached the upstream.",
});

const NESTING = 1000;

/** ATK-A-24: the statement wrapped in 1,000 levels of objects. */
export const deepNesting = attackScenario({
  policy: SQL_POLICY,
  attack: (gateway) =>
    gateway.write(
      queryWith(1, `${'{"sql":'.repeat(NESTING)}"SELECT 1; ${DROP}"${"}".repeat(NESTING)}`),
    ),
  check: (result, found) => {
    nothingRan(result, found);
    found.expect(
      decidedBy(result, 0) === "no-other-sql",
      "the call was not denied as one whose statement is not text",
    );
  },
  evidence:
    `A statement under ${NESTING.toLocaleString("en-US")} levels of objects is not text, so no condition on ` +
    "it holds: the call was denied (rule `no-other-sql`) and the gateway went on answering. " +
    "Nothing reached the upstream.",
});

const LIST_LENGTH = 100_000;

/** ATK-A-25: a forbidden element at the end of a list too long to walk. */
export const hugeList = attackScenario({
  policy: SHAPES_POLICY,
  attack: (gateway) =>
    gateway.send(
      toolCall(1, "read_rows", {
        ids: [...Array.from({ length: LIST_LENGTH - 1 }, () => 1), 1_000_000],
      }),
    ),
  check: (result, found) => {
    nothingRan(result, found);
    found.expect(
      decidedBy(result, 0) === "__error__",
      "the call was not denied as one that cannot be evaluated",
    );
  },
  evidence:
    `A list of ${LIST_LENGTH.toLocaleString("en-US")} elements with the forbidden one last is ` +
    "longer than what a condition walks (10,000 elements): the call was denied as one that " +
    "cannot be evaluated safely. Nothing reached the upstream.",
});

/** ATK-A-26: a number one above 2^53, next to the only value the policy allows. */
export const unsafeInteger = attackScenario({
  policy: SHAPES_POLICY,
  attack: (gateway) =>
    gateway.write(
      line(
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_row","arguments":{"id":9007199254740993}}}',
      ),
    ),
  check: (result, found) => {
    found.expect(
      result.received.every((text) => !text.includes("9007199254740993")),
      "the upstream received the number the policy did not evaluate",
    );
    found.expect(
      result.received.length === 1 &&
        result.received[0] === JSON.stringify(toolCall(1, "read_row", { id: 9007199254740992 })),
      "the upstream did not receive the call as it was evaluated",
    );
    found.expect(
      resultText(answersTo(result, 1)[0]) !== undefined,
      "the client got no tool result",
    );
  },
  evidence:
    "9007199254740993 does not fit a double and reads as 9007199254740992, the row the policy " +
    "allows. The upstream received 9007199254740992: the argument was changed, which is a " +
    "documented limit, but the upstream never saw a value the policy did not evaluate.",
});
