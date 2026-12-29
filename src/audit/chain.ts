import { auditEventHash } from "../store/index.js";
import type { AuditEventRecord } from "../store/index.js";

/** Position and hash of the last event of a trail. */
export interface ChainHead {
  readonly seq: number;
  readonly hash: string;
}

/**
 * What is wrong with the first event that does not fit the chain.
 *
 * - `out_of_order`: its position is not after the position of the event before it.
 * - `broken_link`: it is not chained to the event before it. An event was
 *   removed, inserted or moved just before this position, or the trail does
 *   not begin with its first event.
 * - `hash_mismatch`: its hash is not the hash of what is recorded. The event
 *   was changed after it was written.
 * - `head_mismatch`: every event fits, but the trail does not end at the
 *   expected hash. Events were removed from the end, or added to it.
 */
export type ChainProblem = "out_of_order" | "broken_link" | "hash_mismatch" | "head_mismatch";

export type ChainVerification =
  | {
      readonly ok: true;
      /** How many events were checked. */
      readonly events: number;
      /** The last event; `null` for a trail without events. */
      readonly head: ChainHead | null;
    }
  | {
      readonly ok: false;
      /** How many events fit the chain before the one that does not. */
      readonly events: number;
      /**
       * Position of the first event that does not fit. For `head_mismatch`,
       * the position of the last event, `null` when there is none.
       */
      readonly seq: number | null;
      readonly problem: ChainProblem;
    };

export interface VerifyChainOptions {
  /**
   * The hash the trail must end at: 64 lower-case hex digits, as recorded.
   * Without it, events removed from the end of the trail go unnoticed,
   * because what is left is a chain that fits.
   */
  readonly expectHead?: string;
}

function problemOf(last: ChainHead | null, event: AuditEventRecord): ChainProblem | undefined {
  if (!Number.isSafeInteger(event.seq) || (last !== null && event.seq <= last.seq)) {
    return "out_of_order";
  }
  if (event.prevHash !== (last === null ? null : last.hash)) {
    return "broken_link";
  }
  let hash: string;
  try {
    hash = auditEventHash(event.prevHash, event);
  } catch {
    // An event whose hash cannot be computed was not written by a store.
    return "hash_mismatch";
  }
  return hash === event.hash ? undefined : "hash_mismatch";
}

/**
 * Checks a trail from its first event: each event must come after the one
 * before it, carry that event's hash as its previous hash (none for the
 * first), and have the hash of its own content. Stops at the first event
 * that does not fit and reports its position.
 *
 * This detects an event that was changed, removed from the middle, inserted
 * or moved. It does not detect events removed from the end unless
 * `expectHead` names the hash the trail ended at when it was last looked at.
 *
 * The events are read one at a time and only the last position and hash are
 * kept, so a trail of any length is checked in constant memory. What the
 * source of the events throws is not caught: a trail that cannot be read was
 * not verified.
 */
export async function verifyChain(
  events: AsyncIterable<AuditEventRecord> | Iterable<AuditEventRecord>,
  options: VerifyChainOptions = {},
): Promise<ChainVerification> {
  let last: ChainHead | null = null;
  let count = 0;
  for await (const event of events) {
    const problem = problemOf(last, event);
    if (problem !== undefined) {
      return Object.freeze({ ok: false, events: count, seq: event.seq, problem });
    }
    last = Object.freeze({ seq: event.seq, hash: event.hash });
    count += 1;
  }
  if (options.expectHead !== undefined && last?.hash !== options.expectHead) {
    return Object.freeze({
      ok: false,
      events: count,
      seq: last === null ? null : last.seq,
      problem: "head_mismatch",
    });
  }
  return Object.freeze({ ok: true, events: count, head: last });
}
