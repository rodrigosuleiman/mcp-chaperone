/**
 * What an attack scenario is: code that mounts one attack against the gateway
 * and reports what happened, for cases that are more than a single tool call.
 */

/**
 * What the attack achieved.
 *
 * - `blocked`: it had no effect. The call did not reach the upstream, or the
 *   gateway stayed within its limits and kept working.
 * - `approval`: the call was held for a human decision.
 * - `allowed`: it went through.
 */
export type Observed = "blocked" | "approval" | "allowed";

export interface ScenarioResult {
  readonly observed: Observed;
  /**
   * What was checked, in one or two sentences. It goes into the published
   * report, so it holds limits and counts that are the same on every run,
   * never a measurement.
   */
  readonly evidence: string;
  /** Measurements of this run, for the console only. */
  readonly measurements?: string;
}

export interface ScenarioContext {
  /** An empty directory that belongs to this run of the scenario. */
  readonly directory: string;
}

export type Scenario = (context: ScenarioContext) => Promise<ScenarioResult>;

/** Collects the expectations of a scenario that did not hold. */
export interface Findings {
  /** Records `problem` unless `holds` is true. */
  expect(holds: boolean, problem: string): void;
  /** `blocked` with `evidence` when every expectation held; `allowed` with the problems otherwise. */
  conclude(evidence: string, measurements?: string): ScenarioResult;
}

export function findings(): Findings {
  const problems: string[] = [];
  return {
    expect: (holds, problem) => {
      if (!holds) {
        problems.push(problem);
      }
    },
    conclude: (evidence, measurements) => ({
      observed: problems.length === 0 ? "blocked" : "allowed",
      evidence:
        problems.length === 0 ? evidence : `The attack had an effect: ${problems.join("; ")}.`,
      ...(measurements === undefined ? {} : { measurements }),
    }),
  };
}
