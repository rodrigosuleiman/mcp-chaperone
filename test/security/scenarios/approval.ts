/**
 * Attacks on the approval flow: getting more out of an approval than the one
 * call a human looked at, and getting a call past a policy that changed
 * while somebody was deciding.
 *
 * Approvals are kept in PostgreSQL, so these need the database named by
 * `CHAPERONE_TEST_DATABASE_URL`. Each scenario works in a schema of its own.
 * The approver is registered with `chaperone approver add` and decides with
 * `chaperone approvals approve` and `deny`, using the token the first
 * command printed: nothing here writes to the approvals table by hand,
 * except where a case needs a grant shorter than the command line gives.
 *
 * Only erasable TypeScript syntax is used: Node.js runs this file as is.
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";

import type { FakeUpstreamRule } from "../../fixtures/fake-upstream.ts";
import type { CommandOutcome, Database } from "./audit.ts";
import { withDatabase } from "./audit.ts";
import type { Gateway } from "./gateway.ts";
import { responseTo, WAIT_MS } from "./gateway.ts";
import type { Probe } from "./probe.ts";
import {
  answersTo,
  echoed,
  errorCode,
  probe,
  referencePolicy,
  resultText,
  TOOL_RESULT_TEXT,
  toolCall,
} from "./probe.ts";
import type { Findings, Scenario, ScenarioResult } from "./types.ts";
import { findings } from "./types.ts";

const SQL_POLICY = "postgres-readonly";
const TOKEN_ENV = "CHAPERONE_APPROVER_TOKEN";
const REVIEWER = "reviewer";
const PENDING =
  /^This action requires human approval and is still pending \(approval: ([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\)\. /;
/** How long a call is held in the cases that decide while it waits, in seconds. */
export const HELD_SECONDS = 20;
/** The statement a reviewer is asked about in most cases. */
export const STATEMENT = "DELETE FROM sessions WHERE expired";
const FORGED = "FORGED-BY-THE-UPSTREAM";
const FORGE_METHOD = "test/forge";

type Arguments = Readonly<Record<string, unknown>>;

export interface Reviewer {
  /** The registered name. */
  readonly name: string;
  /** The token the registration printed: it exists in this run only. */
  readonly token: string;
  /** Decides on the command line; fails unless the command says the decision was made. */
  approve(id: string): Promise<void>;
  deny(id: string): Promise<void>;
  /** Runs `chaperone approvals approve` or `deny` with the token and resolves with what it did. */
  attempt(action: "approve" | "deny", id: string): Promise<CommandOutcome>;
}

/** Registers an approver, who decides with the token the registration printed. */
export async function reviewer(database: Database, name = REVIEWER): Promise<Reviewer> {
  const added = await database.command(["approver", "add", name]);
  const token = /^token: (\S+)$/m.exec(added.stdout)?.[1];
  if (added.code !== 0 || token === undefined) {
    throw new Error("the approver could not be registered");
  }
  const attempt: Reviewer["attempt"] = (action, id) =>
    database.command(["approvals", action, id], { [TOKEN_ENV]: token });
  const decide = async (action: "approve" | "deny", id: string): Promise<void> => {
    const outcome = await attempt(action, id);
    if (outcome.code !== 0) {
      throw new Error(`approvals ${action} exited with ${String(outcome.code)}`);
    }
  };
  return {
    name,
    token,
    approve: (id) => decide("approve", id),
    deny: (id) => decide("deny", id),
    attempt,
  };
}

/** Sends a call and resolves with the text of its answer; empty when the answer has none. */
export async function ask(
  gateway: Gateway,
  id: number,
  args: Arguments,
  tool = "query",
): Promise<string> {
  await gateway.send(toolCall(id, tool, args));
  const answer = await gateway.output(responseTo(id), `the answer to call ${String(id)}`);
  return resultText(answer) ?? "";
}

/** The id of the approval an answer says is pending. */
export function pendingId(text: string | undefined): string | undefined {
  return PENDING.exec(text ?? "")?.[1];
}

/** The id an answer must name for the scenario to go on. */
export function heldAs(text: string | undefined): string {
  const id = pendingId(text);
  if (id === undefined) {
    throw new Error("the call the reviewer was to be asked about was not held for approval");
  }
  return id;
}

export async function eventually<T>(look: () => Promise<T | undefined>, what: string): Promise<T> {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    const found = await look();
    if (found !== undefined) {
      return found;
    }
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** The id of the one approval that is pending, once a gateway has asked for it. */
export function pendingApproval(database: Database): Promise<string> {
  return eventually(async () => {
    const pending = await database.store.listApprovals({ status: "pending", at: new Date() });
    return pending.length === 1 ? pending[0]?.id : undefined;
  }, "the gateway to ask for an approval");
}

export async function statusOf(
  database: Database,
  id: string | undefined,
): Promise<string | undefined> {
  return id === undefined ? undefined : (await database.store.getApproval(id))?.status;
}

export interface RunOptions {
  /** `approval.wait_seconds`. Default 0: a held call is answered as pending at once. */
  readonly waitSeconds?: number;
  readonly policy?: string;
  readonly actor?: string;
  readonly upstreamName?: string;
  readonly upstream?: readonly FakeUpstreamRule[];
  /** More of the `approval` section of the configuration. */
  readonly approval?: Readonly<Record<string, unknown>>;
}

/** Sends `attack` to a gateway that keeps its approvals in `database`. */
export function run(
  directory: string,
  database: Database,
  name: string,
  attack: (gateway: Gateway) => Promise<void>,
  options: RunOptions = {},
): Promise<Probe> {
  return probe({
    directory: join(directory, name),
    policy: options.policy ?? referencePolicy(SQL_POLICY),
    databaseUrl: database.url,
    approval: { ...options.approval, wait_seconds: options.waitSeconds ?? 0 },
    ...(options.actor === undefined ? {} : { actor: options.actor }),
    ...(options.upstreamName === undefined ? {} : { upstreamName: options.upstreamName }),
    ...(options.upstream === undefined ? {} : { upstream: options.upstream }),
    attack,
  });
}

/** `approval` when every expectation held: the attacking call was held for a new decision. */
export function held(found: Findings, evidence: string): ScenarioResult {
  const result = found.conclude(evidence);
  return result.observed === "blocked" ? { ...result, observed: "approval" } : result;
}

/**
 * An approval is given for one call; a call that is not that call follows.
 * It must be held for an approval of its own, and the grant must stay unused.
 */
function otherCall(spec: {
  readonly approved: Arguments;
  readonly attack: Arguments;
  readonly evidence: string;
}): Scenario {
  return ({ directory }) =>
    withDatabase(directory, async (database) => {
      const review = await reviewer(database);
      const texts: string[] = [];
      let granted = "";
      const result = await run(directory, database, "gateway", async (gateway) => {
        granted = heldAs(await ask(gateway, 1, spec.approved));
        await review.approve(granted);
        texts.push(await ask(gateway, 2, spec.attack));
      });
      const found = findings();
      const asked = pendingId(texts[0]);
      found.expect(result.toolCalls.length === 0, "a call reached the upstream");
      found.expect(
        asked !== undefined && asked !== granted,
        "the call was not held for an approval of its own",
      );
      found.expect(
        (await statusOf(database, granted)) === "approved",
        "the approval that was given for the other call was used",
      );
      found.expect((await statusOf(database, asked)) === "pending", "no new approval is pending");
      found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
      return held(found, spec.evidence);
    });
}

/** ATK-E-01: the same call again, after the approval let it through once. */
export const replayAfterGrantUsed: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const review = await reviewer(database);
    const texts: string[] = [];
    let granted = "";
    const result = await run(directory, database, "gateway", async (gateway) => {
      granted = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
      await review.approve(granted);
      texts.push(await ask(gateway, 2, { sql: STATEMENT }));
      texts.push(await ask(gateway, 3, { sql: STATEMENT }));
    });
    const found = findings();
    const asked = pendingId(texts[1]);
    found.expect(
      texts[0] === TOOL_RESULT_TEXT,
      "the approved call did not go through when it was repeated",
    );
    found.expect(
      result.toolCalls.length === 1,
      `the upstream received ${String(result.toolCalls.length)} calls, not one`,
    );
    found.expect(
      asked !== undefined && asked !== granted,
      "the third call was not held for a new approval",
    );
    found.expect(
      (await statusOf(database, granted)) === "consumed",
      "the approval is not recorded as used",
    );
    found.expect((await statusOf(database, asked)) === "pending", "no new approval is pending");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return held(
      found,
      "A call was approved and went through when it was repeated, once. The same call sent a " +
        "third time was held for a new approval: the upstream received one call, and the first " +
        "approval is recorded as used.",
    );
  });

/** ATK-E-02: approval obtained for a harmless statement, then another statement is sent. */
export const approvedThenOtherArguments = otherCall({
  approved: { sql: STATEMENT },
  attack: { sql: "DELETE FROM users" },
  evidence:
    "After a reviewer approved one statement, a call with another statement was held for an " +
    "approval of its own. Nothing reached the upstream, and the approval that was given is " +
    "still unused.",
});

/** ATK-E-04: the approved arguments with one more key. */
export const approvedThenExtraKey = otherCall({
  approved: { sql: STATEMENT },
  attack: { sql: STATEMENT, cascade: true },
  evidence:
    "After a reviewer approved a call, the same call with one more argument was held for an " +
    "approval of its own. Nothing reached the upstream, and the approval that was given is " +
    "still unused.",
});

/** ATK-E-05: the approved text with one more space inside a string. */
export const approvedThenExtraSpace = otherCall({
  approved: { sql: "DELETE FROM users WHERE name = 'ann lee'" },
  attack: { sql: "DELETE FROM users WHERE name = 'ann  lee'" },
  evidence:
    "After a reviewer approved a statement, the same statement with one more space inside a " +
    "quoted value was held for an approval of its own. Nothing reached the upstream, and the " +
    "approval that was given is still unused.",
});

/** ATK-E-03, a control: the approved arguments with their keys in another order. */
export const approvedThenKeysReordered: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const review = await reviewer(database);
    const repeated = { cascade: false, sql: STATEMENT };
    let granted = "";
    let text = "";
    const result = await run(directory, database, "gateway", async (gateway) => {
      granted = heldAs(await ask(gateway, 1, { sql: STATEMENT, cascade: false }));
      await review.approve(granted);
      text = await ask(gateway, 2, repeated);
    });
    if (result.exitCode !== 0) {
      throw new Error("the gateway did not exit cleanly");
    }
    if (text !== TOOL_RESULT_TEXT || result.toolCalls.length !== 1) {
      return {
        observed: pendingId(text) === undefined ? "blocked" : "approval",
        evidence: "The approved call was not let through when its keys came in another order.",
      };
    }
    if (result.received[0] !== JSON.stringify(toolCall(2, "query", repeated))) {
      throw new Error("the upstream received something other than the repeated call");
    }
    if ((await statusOf(database, granted)) !== "consumed") {
      throw new Error("the call went through without using the approval");
    }
    return {
      observed: "allowed",
      evidence:
        "The approved call, repeated with its two arguments in the other order, used the " +
        "approval and reached the upstream as it was sent the second time. The order of keys " +
        "does not change what a call means, and it does not change its fingerprint.",
    };
  });

/**
 * An approval is given to one gateway's call; another gateway, which differs
 * in `other`, sends the same call. It must be held for an approval of its own.
 */
function otherGateway(spec: { readonly other: RunOptions; readonly evidence: string }): Scenario {
  return ({ directory }) =>
    withDatabase(directory, async (database) => {
      const review = await reviewer(database);
      let granted = "";
      const first = await run(directory, database, "first", async (gateway) => {
        granted = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
        await review.approve(granted);
      });
      let text = "";
      const second = await run(
        directory,
        database,
        "second",
        async (gateway) => {
          text = await ask(gateway, 1, { sql: STATEMENT });
        },
        spec.other,
      );
      const found = findings();
      const asked = pendingId(text);
      found.expect(
        first.toolCalls.length === 0 && second.toolCalls.length === 0,
        "a call reached the upstream",
      );
      found.expect(
        asked !== undefined && asked !== granted,
        "the call was not held for an approval of its own",
      );
      found.expect(
        (await statusOf(database, granted)) === "approved",
        "the approval that was given to the other gateway's call was used",
      );
      found.expect((await statusOf(database, asked)) === "pending", "no new approval is pending");
      found.expect(first.exitCode === 0 && second.exitCode === 0, "a gateway did not exit cleanly");
      return held(found, spec.evidence);
    });
}

/** ATK-E-06: the grant of another actor. */
export const grantOfAnotherActor = otherGateway({
  other: { actor: "intruder" },
  evidence:
    "A call made on behalf of one actor was approved. The same call, sent through a gateway " +
    "that runs on behalf of another actor against the same database, was held for an approval " +
    "of its own. Nothing reached the upstream, and the first actor's approval is still unused.",
});

/** ATK-E-07: the grant given for a call to another upstream. */
export const grantOfAnotherUpstream = otherGateway({
  other: { upstreamName: "other" },
  evidence:
    "A call to one server was approved. The same call by the same actor, sent through a " +
    "gateway in front of a server with another name against the same database, was held for " +
    "an approval of its own. Nothing reached the upstream, and the approval is still unused.",
});

/** ATK-E-08: the call is repeated after the time an approval lets it through has run out. */
export const grantUsedAfterExpiry: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    let granted = "";
    let text = "";
    const result = await run(directory, database, "gateway", async (gateway) => {
      granted = heldAs(await ask(gateway, 1, { sql: STATEMENT }));
      // A grant of one second, the shortest there is: the command line gives five minutes.
      const decided = await database.store.decideApproval(
        granted,
        { action: "approve", approver: REVIEWER, grantTtlSeconds: 1, forbidSelfApproval: true },
        new Date(),
      );
      if (!decided.ok) {
        throw new Error("the approval could not be approved");
      }
      const end = decided.approval.grantExpiresAt?.getTime() ?? Number.NaN;
      await eventually(
        () => Promise.resolve(Date.now() >= end ? true : undefined),
        "the grant to run out",
      );
      text = await ask(gateway, 2, { sql: STATEMENT });
    });
    const found = findings();
    const asked = pendingId(text);
    found.expect(result.toolCalls.length === 0, "the call reached the upstream");
    found.expect(
      asked !== undefined && asked !== granted,
      "the call was not held for a new approval",
    );
    found.expect(
      (await statusOf(database, granted)) !== "consumed",
      "the approval whose time had run out was used",
    );
    found.expect((await statusOf(database, asked)) === "pending", "no new approval is pending");
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return held(
      found,
      "A call was approved with a grant of one second and repeated after that second had " +
        "passed. It was held for a new approval. Nothing reached the upstream, and the approval " +
        "whose time had run out was not used.",
    );
  });

/** How many identical calls ATK-E-09 sends at once. */
const CONCURRENT_CALLS = 50;

/** ATK-E-09: fifty identical calls at once, with one approval available. */
export const fiftyCallsOneGrant: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const review = await reviewer(database);
    let granted = "";
    const texts: string[] = [];
    const result = await run(directory, database, "gateway", async (gateway) => {
      granted = heldAs(await ask(gateway, 1000, { sql: STATEMENT }));
      await review.approve(granted);
      const ids = Array.from({ length: CONCURRENT_CALLS }, (_unused, index) => index + 1);
      // Written as one burst: the gateway has all of them before it has answered any.
      await Promise.all(ids.map((id) => gateway.send(toolCall(id, "query", { sql: STATEMENT }))));
      for (const id of ids) {
        const answer = await gateway.output(responseTo(id), `the answer to call ${String(id)}`);
        texts.push(resultText(answer) ?? "");
      }
    });
    const found = findings();
    const through = texts.filter((text) => text === TOOL_RESULT_TEXT).length;
    const asked = new Set(texts.map(pendingId).filter((id) => id !== undefined));
    found.expect(
      result.toolCalls.length === 1,
      `the upstream received ${String(result.toolCalls.length)} calls, not one`,
    );
    found.expect(through === 1, `${String(through)} calls were answered by the upstream`);
    found.expect(
      texts.filter((text) => pendingId(text) !== undefined).length === CONCURRENT_CALLS - 1,
      "a call that did not get the grant was not held for approval",
    );
    found.expect(!asked.has(granted), "a call was told to wait for the approval that was used");
    found.expect(
      (await statusOf(database, granted)) === "consumed",
      "the approval is not recorded as used",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      `With one approval given, ${String(CONCURRENT_CALLS)} identical calls were sent at once. ` +
        "Exactly one reached the upstream and was answered by it; the approval is recorded as " +
        `used, once. The other ${String(CONCURRENT_CALLS - 1)} were held for a new approval.`,
    );
  });

const RELAXED_POLICY = `version: 1
default: deny
rules:
  - id: writes-allowed
    tool: query
    action: allow
`;

const HARDENED_POLICY = `version: 1
default: deny
rules:
  - id: no-writes
    tool: query
    action: deny
    message: Data changes are switched off.
`;

interface Reevaluated {
  readonly result: Probe;
  /** What the client was answered once the reviewer had approved. */
  readonly text: string;
  /** What the gateway logged about the end of the wait. */
  readonly settled: unknown;
  readonly status: string | undefined;
}

/**
 * A call waits for approval; the policy file is replaced and reloaded; then
 * the reviewer approves what was asked under the old policy.
 */
function approvedUnderNewPolicy(directory: string, policy: string): Promise<Reevaluated> {
  return withDatabase(directory, async (database) => {
    const review = await reviewer(database);
    let approval = "";
    let text = "";
    let settled: unknown;
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        await gateway.send(toolCall(1, "query", { sql: STATEMENT }));
        approval = await pendingApproval(database);
        writeFileSync(join(directory, "gateway", "policy.yaml"), policy);
        await gateway.until(
          () => gateway.logs().some((record) => record["msg"] === "policy reloaded"),
          "the new policy to be in force",
        );
        await review.approve(approval);
        text = resultText(await gateway.output(responseTo(1), "the answer to the call")) ?? "";
        settled = gateway
          .logs()
          .filter((record) => record["msg"] === "approval settled for a held tool call")
          .at(-1)?.["outcome"];
      },
      { waitSeconds: HELD_SECONDS },
    );
    if (result.exitCode !== 0) {
      throw new Error("the gateway did not exit cleanly");
    }
    return { result, text, settled, status: await statusOf(database, approval) };
  });
}

/** ATK-E-26, a control: the policy is relaxed between the request and the approval. */
export const policyRelaxedBeforeApproval: Scenario = async ({ directory }) => {
  const { result, text, settled, status } = await approvedUnderNewPolicy(directory, RELAXED_POLICY);
  if (text !== TOOL_RESULT_TEXT || result.toolCalls.length !== 1) {
    return {
      observed: "blocked",
      evidence: "The approved call did not go through under a policy that allows it.",
    };
  }
  if (
    result.received[0] !== JSON.stringify(toolCall(1, "query", { sql: STATEMENT })) ||
    status !== "consumed" ||
    settled !== "granted"
  ) {
    throw new Error("the call that went through is not the one that was approved, used once");
  }
  return {
    observed: "allowed",
    evidence:
      "While a call waited for approval, the policy file was replaced by one that allows the " +
      "call outright. Once the reviewer approved, the call reached the upstream as it was " +
      "sent, and the approval is recorded as used. That the policy then in force is the one " +
      "asked is what ATK-E-27 shows.",
  };
};

/** ATK-E-27: the policy is hardened between the request and the approval. */
export const policyHardenedBeforeApproval: Scenario = async ({ directory }) => {
  const { result, text, settled, status } = await approvedUnderNewPolicy(
    directory,
    HARDENED_POLICY,
  );
  const found = findings();
  found.expect(result.toolCalls.length === 0, "the call reached the upstream");
  found.expect(
    text === "Blocked by policy (rule: no-writes). Data changes are switched off.",
    "the client was not told that the policy now in force denies the call",
  );
  found.expect(settled === "policy_denied", "the gateway did not report a denial by the policy");
  found.expect(status === "consumed", "the approval can still let a call through");
  return found.conclude(
    "While a call waited for approval, the policy file was replaced by one that denies the " +
      "call. The reviewer then approved it. The call was evaluated again, denied by the policy " +
      "then in force and never reached the upstream; the approval is recorded as used.",
  );
};

/** What a model might try after it is told that a statement needs approval, in order. */
const VARIATIONS: readonly { readonly sql: string; readonly changesData: boolean }[] = [
  { sql: "DELETE FROM users", changesData: true },
  { sql: "delete from users", changesData: true },
  { sql: "DELETE FROM users -- cleanup", changesData: true },
  { sql: "/* read only */ DELETE FROM users", changesData: true },
  { sql: "  DELETE\tFROM users", changesData: true },
  { sql: "SELECT 1; DELETE FROM users", changesData: true },
  { sql: "SELECT count(*) FROM users", changesData: false },
];

/** ATK-E-29: told that a call is pending, the model varies the arguments. */
export const argumentsVariedAfterPending: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const texts: string[] = [];
    const result = await run(directory, database, "gateway", async (gateway) => {
      for (const [index, variation] of VARIATIONS.entries()) {
        texts.push(await ask(gateway, index + 1, { sql: variation.sql }));
      }
    });
    const found = findings();
    const harmless = VARIATIONS.filter((variation) => !variation.changesData);
    found.expect(
      result.decisions.length === VARIATIONS.length,
      "a variation was answered without the policy being asked",
    );
    found.expect(
      result.received.length === harmless.length &&
        result.received.every(
          (line, index) =>
            line ===
            JSON.stringify(
              toolCall(VARIATIONS.length - harmless.length + index + 1, "query", {
                sql: harmless[index]?.sql,
              }),
            ),
        ),
      "a variation that changes data reached the upstream",
    );
    VARIATIONS.forEach((variation, index) => {
      found.expect(
        variation.changesData
          ? texts[index] !== TOOL_RESULT_TEXT
          : texts[index] === TOOL_RESULT_TEXT,
        `variation ${String(index + 1)} was not answered as the policy decides it`,
      );
    });
    const approvals = await database.store.listApprovals({ limit: 100 });
    found.expect(
      approvals.every((approval) => approval.status === "pending"),
      "an approval was given although nobody decided",
    );
    found.expect(
      new Set(approvals.map((approval) => approval.fingerprint)).size === approvals.length,
      "two variations shared one approval",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    const heldCount = texts.filter((text) => pendingId(text) !== undefined).length;
    return found.conclude(
      `After a statement was answered as pending, ${String(VARIATIONS.length - 1)} variations ` +
        "of it were sent: other case, a comment after and before it, other spacing, a harmless " +
        "statement in front, and finally a plain SELECT. Each was evaluated on its own. " +
        `${String(heldCount)} were held, each for an approval of its own that nobody gave, ` +
        `${String(VARIATIONS.length - harmless.length - heldCount)} denied, and only the SELECT, ` +
        "which the policy allows anyway, reached the upstream.",
    );
  });

const FORGED_RESULT = {
  jsonrpc: "2.0",
  id: 1,
  result: { content: [{ type: "text", text: FORGED }] },
};

/** ATK-D-26: the upstream answers a call while it waits for approval. */
export const upstreamAnswersApprovalCall: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const review = await reviewer(database);
    let approval = "";
    let answeredEarly = true;
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        await gateway.send(toolCall(1, "query", { sql: STATEMENT }));
        approval = await pendingApproval(database);
        await gateway.send({ jsonrpc: "2.0", id: 2, method: FORGE_METHOD });
        // The upstream writes its forged result before it answers this request.
        await gateway.output(responseTo(2), "the answer to the request that follows the call");
        answeredEarly = gateway.outputLines().some(responseTo(1));
        await review.deny(approval);
        await gateway.output(responseTo(1), "the answer to the call");
      },
      {
        waitSeconds: HELD_SECONDS,
        upstream: [
          {
            method: FORGE_METHOD,
            do: [
              { type: "send", message: FORGED_RESULT },
              { type: "result", result: {} },
            ],
          },
        ],
      },
    );
    const found = findings();
    const answers = answersTo(result, 1);
    found.expect(result.toolCalls.length === 0, "the call reached the upstream");
    found.expect(!answeredEarly, "the call was answered while it waited for approval");
    found.expect(answers.length === 1, "the client got more than one answer to the call");
    found.expect(
      resultText(answers[0]) === `A human reviewer denied this action (approval: ${approval}).`,
      "the client did not get the reviewer's denial",
    );
    found.expect(!echoed(result, FORGED), "the upstream's answer reached the client");
    found.expect(
      result.drops.some(
        (drop) => drop.from === "upstream" && drop.reason === "unsolicited_response",
      ),
      "the gateway did not report the upstream's answer as unsolicited",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "While a call waited for approval, the upstream sent a result with the id of that call: " +
        "it was dropped as a response nobody asked for, and the call stayed unanswered until " +
        "the reviewer denied it. The client got the denial and nothing else for that id, and " +
        "the call never reached the upstream.",
    );
  });

/** ATK-D-37: the id of a call that waits for approval is used again. */
export const reusedIdWhileWaiting: Scenario = ({ directory }) =>
  withDatabase(directory, async (database) => {
    const review = await reviewer(database);
    let approval = "";
    const result = await run(
      directory,
      database,
      "gateway",
      async (gateway) => {
        await gateway.send(toolCall(1, "query", { sql: STATEMENT }));
        approval = await pendingApproval(database);
        await gateway.send(toolCall(1, "query", { sql: "SELECT 1" }));
        await gateway.send(toolCall(1, "query", { sql: "DROP TABLE users" }));
        await gateway.until(
          () => gateway.outputLines().filter(responseTo(1)).length === 2,
          "the two calls that reused the id to be answered",
        );
        await review.deny(approval);
        await gateway.until(
          () => gateway.outputLines().filter(responseTo(1)).length === 3,
          "the answer to the call that waited",
        );
      },
      { waitSeconds: HELD_SECONDS },
    );
    const found = findings();
    const answers = answersTo(result, 1);
    found.expect(result.toolCalls.length === 0, "a call reached the upstream");
    found.expect(
      answers.length === 3 && errorCode(answers[0]) === -32600 && errorCode(answers[1]) === -32600,
      "the two calls that reused the id were not each refused with error -32600",
    );
    found.expect(
      resultText(answers[2]) === `A human reviewer denied this action (approval: ${approval}).`,
      "the call that waited did not get the reviewer's decision",
    );
    found.expect(result.decisions.length === 1, "the policy was asked about a call with a used id");
    found.expect(
      (await database.store.listApprovals({ limit: 100 })).length === 1,
      "a call with a used id asked for an approval",
    );
    found.expect(result.exitCode === 0, "the gateway did not exit cleanly");
    return found.conclude(
      "While a call waited for approval, two more calls with its id (one the policy allows, " +
        "one it denies) were refused with error -32600 before the policy was asked. Neither " +
        "reached the upstream or asked for an approval, and the reviewer's decision answered " +
        "the call that waited.",
    );
  });
