import { randomUUID } from "node:crypto";

import { statusAt, transition } from "../approval/index.js";
import type { ApprovalEvent } from "../approval/index.js";

import {
  checkActor,
  checkApprovalId,
  checkInstance,
  checkLookup,
  checkMaxPending,
  checkMaxWaiters,
  checkNow,
  checkWait,
  copyApproval,
  createWaiters,
  decisionRefusal,
  prepareApproval,
  prepareApprovalFilter,
  prepareDecision,
} from "./approval.js";
import {
  auditEventHash,
  checkApprover,
  checkApproverName,
  checkTokenHash,
  prepareAuditEvent,
  prepareAuditFilter,
  prepareFromSeq,
} from "./event.js";
import { latestSchemaVersion } from "./migrations.js";
import { DEFAULT_MAX_APPROVAL_WAITERS, StoreError } from "./types.js";
import type {
  Approval,
  ApprovalDecision,
  ApprovalFilter,
  Approver,
  AuditEventInput,
  AuditEventRecord,
  AuditFilter,
  JsonValue,
  NewApproval,
  OpenedApproval,
  Store,
} from "./types.js";

/** How many audit events the memory store keeps unless told otherwise. */
export const DEFAULT_MEMORY_AUDIT_EVENTS = 10_000;
/** How many approvals the memory store keeps unless told otherwise. */
export const DEFAULT_MEMORY_APPROVALS = 10_000;
/** How many approvers a store takes. */
export const MAX_APPROVERS = 1000;

export interface MemoryStoreOptions {
  /**
   * How many audit events are kept. Once there are more, the oldest are
   * forgotten: positions and hashes carry on, but the trail no longer starts
   * at its first event, and the id of a forgotten event can be used again. Default: {@link DEFAULT_MEMORY_AUDIT_EVENTS}.
   */
  readonly maxAuditEvents?: number;
  /**
   * How many approvals are kept. Once there are as many, creating one
   * forgets the oldest that is settled or expired at that time; when every
   * one of them is still pending or approved, the new one is refused as
   * `full`. Default: {@link DEFAULT_MEMORY_APPROVALS}.
   */
  readonly maxApprovals?: number;
  /**
   * How many calls of `waitForChange` may wait at once; one more is refused
   * as `busy`. Default: {@link DEFAULT_MAX_APPROVAL_WAITERS}.
   */
  readonly maxWaiters?: number;
  /** The time, for what the store itself dates. Default: the system clock. */
  readonly now?: () => Date;
  /** Ids for what the store itself creates. Default: random UUIDs. */
  readonly newId?: () => string;
}

function copyJson(value: JsonValue): JsonValue {
  return value === null ? null : structuredClone(value);
}

/** A copy the caller may change without changing what the store holds. */
function copyEvent(record: AuditEventRecord): AuditEventRecord {
  return {
    ...record,
    ts: new Date(record.ts.getTime()),
    argsRedacted: copyJson(record.argsRedacted),
    detail: copyJson(record.detail),
  };
}

function copyApprover(approver: Approver): Approver {
  return {
    ...approver,
    createdAt: new Date(approver.createdAt.getTime()),
    disabledAt: approver.disabledAt === null ? null : new Date(approver.disabledAt.getTime()),
  };
}

/**
 * A store that keeps everything in the memory of this process, for tests
 * and for trying the gateway without a database. Nothing survives the
 * process, nothing is shared with another one, and only the most recent
 * audit events are kept.
 */
export function createMemoryStore(options: MemoryStoreOptions = {}): Store {
  const maxAuditEvents = options.maxAuditEvents ?? DEFAULT_MEMORY_AUDIT_EVENTS;
  if (!Number.isSafeInteger(maxAuditEvents) || maxAuditEvents < 1) {
    throw new StoreError("invalid_input", { field: "maxAuditEvents" });
  }
  const maxApprovals = options.maxApprovals ?? DEFAULT_MEMORY_APPROVALS;
  if (!Number.isSafeInteger(maxApprovals) || maxApprovals < 1) {
    throw new StoreError("invalid_input", { field: "maxApprovals" });
  }
  const waiters = createWaiters(
    checkMaxWaiters(options.maxWaiters ?? DEFAULT_MAX_APPROVAL_WAITERS),
  );
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? randomUUID;

  /** Oldest first. Positions are consecutive, so an event is found by subtraction. */
  const events: AuditEventRecord[] = [];
  const eventIds = new Set<string>();
  let head: { seq: number; hash: string } | null = null;
  /** In the order they were created. Each one is replaced, never changed, when it takes a step. */
  const approvals = new Map<string, Approval>();
  const approvers = new Map<string, Approver>();
  let closed = false;

  function open(): void {
    if (closed) {
      throw new StoreError("closed");
    }
  }

  /** Runs `action` as a store operation: asynchronously, and never on a closed store. */
  async function operation<T>(action: () => T): Promise<T> {
    await Promise.resolve();
    open();
    return action();
  }

  /**
   * Takes one step of the state machine on a recorded approval. The state
   * machine decides alone: a step it refuses leaves everything as it was.
   */
  function take(id: string, event: ApprovalEvent): Approval | undefined {
    const approval = approvals.get(id);
    const result = approval === undefined ? undefined : transition(approval, event);
    if (result?.ok !== true) {
      return undefined;
    }
    approvals.set(id, result.approval);
    waiters.settle(result.approval);
    return result.approval;
  }

  /** How many approvals of the actor are pending at `now`. */
  function pendingOf(actor: string, now: Date): number {
    let count = 0;
    for (const approval of approvals.values()) {
      if (approval.actor === actor && statusAt(approval, now) === "pending") {
        count += 1;
      }
    }
    return count;
  }

  /** Records a checked approval, making room for it when the store is full. */
  function insert(approval: Approval): Approval {
    if (approvals.has(approval.id)) {
      throw new StoreError("duplicate", { field: "id" });
    }
    if (approvals.size >= maxApprovals) {
      let settled: string | undefined;
      for (const kept of approvals.values()) {
        const status = statusAt(kept, approval.createdAt);
        if (status !== "pending" && status !== "approved") {
          settled = kept.id;
          break;
        }
      }
      if (settled === undefined) {
        throw new StoreError("full", { field: "approvals" });
      }
      approvals.delete(settled);
    }
    approvals.set(approval.id, Object.freeze(approval));
    return copyApproval(approval);
  }

  /** The first approval, oldest first by `order`, that has `status` at `now` for this call. */
  function find(
    status: "pending" | "approved",
    fingerprint: string,
    actor: string,
    now: Date,
    order: (approval: Approval) => number,
  ): Approval | null {
    let found: Approval | null = null;
    for (const approval of approvals.values()) {
      if (
        approval.fingerprint === fingerprint &&
        approval.actor === actor &&
        statusAt(approval, now) === status &&
        (found === null ||
          order(approval) < order(found) ||
          (order(approval) === order(found) && approval.id < found.id))
      ) {
        found = approval;
      }
    }
    return found === null ? null : copyApproval(found);
  }

  return {
    migrate: () => operation(() => undefined),
    schemaVersion: () => operation(latestSchemaVersion),
    close: () => {
      closed = true;
      waiters.close();
      return Promise.resolve();
    },

    appendAudit: (event: AuditEventInput) =>
      operation(() => {
        const { fields } = prepareAuditEvent(event);
        if (eventIds.has(fields.id)) {
          throw new StoreError("duplicate", { field: "id" });
        }
        const prevHash = head === null ? null : head.hash;
        const record: AuditEventRecord = {
          ...fields,
          seq: head === null ? 1 : head.seq + 1,
          prevHash,
          hash: auditEventHash(prevHash, fields),
        };
        events.push(record);
        eventIds.add(record.id);
        head = { seq: record.seq, hash: record.hash };
        for (const dropped of events.splice(0, events.length - maxAuditEvents)) {
          eventIds.delete(dropped.id);
        }
        return copyEvent(record);
      }),

    listAudit: (filter: AuditFilter) =>
      operation(() => {
        const wanted = prepareAuditFilter(filter);
        return events
          .filter(
            (record) =>
              (wanted.tool === undefined || record.tool === wanted.tool) &&
              (wanted.actor === undefined || record.actor === wanted.actor) &&
              (wanted.decision === undefined || record.decision === wanted.decision) &&
              (wanted.since === undefined || record.ts.getTime() >= wanted.since.getTime()) &&
              (wanted.until === undefined || record.ts.getTime() < wanted.until.getTime()),
          )
          .slice(-wanted.limit)
          .map(copyEvent);
      }),

    iterateAudit: (fromSeq?: number) => {
      async function* iterate(): AsyncGenerator<AuditEventRecord> {
        let next = await operation(() => prepareFromSeq(fromSeq));
        for (;;) {
          // Looked up again on every step: the trail may grow, or lose its oldest events, meanwhile.
          const record = await operation(() => {
            const oldest = events[0];
            return oldest === undefined ? undefined : events[Math.max(0, next - oldest.seq)];
          });
          if (record === undefined) {
            return;
          }
          next = record.seq + 1;
          yield copyEvent(record);
        }
      }
      return iterate();
    },

    auditHead: () => operation(() => (head === null ? null : { ...head })),

    findGrant: (fingerprint: string, actor: string, now: Date) =>
      operation(() => {
        checkLookup(fingerprint, actor);
        return find("approved", fingerprint, actor, checkNow(now), (approval) =>
          // An approved approval always has the end of its grant: the state machine reads no other.
          Number(approval.grantExpiresAt),
        );
      }),

    consumeGrant: (id: string, instance: string, now: Date) =>
      operation(() => {
        checkApprovalId(id);
        checkInstance(instance);
        return take(id, { type: "consume", at: checkNow(now), instance }) !== undefined;
      }),

    findPending: (fingerprint: string, actor: string, now: Date) =>
      operation(() => {
        checkLookup(fingerprint, actor);
        return find("pending", fingerprint, actor, checkNow(now), (approval) =>
          approval.createdAt.getTime(),
        );
      }),

    countPending: (actor: string, now: Date) =>
      operation(() => {
        checkActor(actor);
        return pendingOf(actor, checkNow(now));
      }),

    createApproval: (input: NewApproval) =>
      operation(() => insert(prepareApproval(input).approval)),

    openApproval: (input: NewApproval, maxPending: number) =>
      operation((): OpenedApproval => {
        const { approval } = prepareApproval(input);
        const most = checkMaxPending(maxPending);
        // Nothing else runs between the lookup and the insert: an operation is one synchronous step.
        const existing = find(
          "pending",
          approval.fingerprint,
          approval.actor,
          approval.createdAt,
          (pending) => pending.createdAt.getTime(),
        );
        if (existing !== null) {
          return { outcome: "existing", approval: existing };
        }
        if (pendingOf(approval.actor, approval.createdAt) >= most) {
          return { outcome: "limit", approval: null };
        }
        return { outcome: "created", approval: insert(approval) };
      }),

    getApproval: (id: string) =>
      operation(() => {
        checkApprovalId(id);
        const approval = approvals.get(id);
        return approval === undefined ? null : copyApproval(approval);
      }),

    listApprovals: (filter: ApprovalFilter) =>
      operation(() => {
        const wanted = prepareApprovalFilter(filter);
        return [...approvals.values()]
          .filter(
            (approval) =>
              (wanted.actor === undefined || approval.actor === wanted.actor) &&
              (wanted.status === undefined ||
                (wanted.at === undefined ? approval.status : statusAt(approval, wanted.at)) ===
                  wanted.status),
          )
          .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime() || (a.id < b.id ? -1 : 1))
          .slice(0, wanted.limit)
          .map(copyApproval);
      }),

    decideApproval: (id: string, decision: ApprovalDecision, now: Date) =>
      operation(() => {
        checkApprovalId(id);
        const event = prepareDecision(decision, now);
        const decided = take(id, event);
        if (decided !== undefined) {
          return { ok: true, approval: copyApproval(decided) };
        }
        const approval = approvals.get(id);
        return approval === undefined
          ? { ok: false, reason: "not_found", status: null }
          : decisionRefusal(approval, event);
      }),

    cancelApproval: (id: string, now: Date) =>
      operation(() => {
        checkApprovalId(id);
        return take(id, { type: "cancel", at: checkNow(now) }) !== undefined;
      }),

    expireDue: (now: Date) =>
      operation(() => {
        const at = checkNow(now);
        let count = 0;
        for (const id of [...approvals.keys()]) {
          if (take(id, { type: "expire", at }) !== undefined) {
            count += 1;
          }
        }
        return count;
      }),

    waitForChange: async (id: string, timeoutMs: number, signal: AbortSignal) => {
      await Promise.resolve();
      open();
      checkWait(id, timeoutMs, signal);
      // Nothing is awaited between reading the approval and waiting for it: no step can be missed.
      const current = approvals.get(id);
      if (current === undefined || signal.aborted) {
        return null;
      }
      if (current.status !== "pending") {
        return copyApproval(current);
      }
      return timeoutMs === 0 ? null : waiters.wait(id, timeoutMs, signal);
    },

    addApprover: (name: string, tokenHash: string) =>
      operation(() => {
        checkApprover(name, tokenHash);
        if (approvers.has(name)) {
          throw new StoreError("duplicate", { field: "name" });
        }
        for (const existing of approvers.values()) {
          if (existing.tokenHash === tokenHash) {
            throw new StoreError("duplicate", { field: "tokenHash" });
          }
        }
        if (approvers.size >= MAX_APPROVERS) {
          throw new StoreError("full", { field: "approvers" });
        }
        const approver: Approver = {
          id: newId(),
          name,
          tokenHash,
          createdAt: new Date(now().getTime()),
          disabledAt: null,
        };
        approvers.set(name, approver);
        return copyApprover(approver);
      }),

    findApproverByTokenHash: (hash: string) =>
      operation(() => {
        checkTokenHash(hash);
        for (const approver of approvers.values()) {
          if (approver.tokenHash === hash) {
            return approver.disabledAt === null ? copyApprover(approver) : null;
          }
        }
        return null;
      }),

    listApprovers: () =>
      operation(() =>
        [...approvers.values()]
          .sort((a, b) => (a.name < b.name ? -1 : 1))
          .map((approver) => copyApprover(approver)),
      ),

    disableApprover: (name: string) =>
      operation(() => {
        checkApproverName(name);
        const approver = approvers.get(name);
        if (approver === undefined) {
          return false;
        }
        if (approver.disabledAt === null) {
          approvers.set(name, { ...approver, disabledAt: new Date(now().getTime()) });
        }
        return true;
      }),
  };
}
