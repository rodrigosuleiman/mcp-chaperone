import { randomUUID } from "node:crypto";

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
import { StoreError } from "./types.js";
import type {
  Approver,
  AuditEventInput,
  AuditEventRecord,
  AuditFilter,
  JsonValue,
  Store,
} from "./types.js";

/** How many audit events the memory store keeps unless told otherwise. */
export const DEFAULT_MEMORY_AUDIT_EVENTS = 10_000;
/** How many approvers a store takes. */
export const MAX_APPROVERS = 1000;

export interface MemoryStoreOptions {
  /**
   * How many audit events are kept. Once there are more, the oldest are
   * forgotten: positions and hashes carry on, but the trail no longer starts
   * at its first event, and the id of a forgotten event can be used again. Default: {@link DEFAULT_MEMORY_AUDIT_EVENTS}.
   */
  readonly maxAuditEvents?: number;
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
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? randomUUID;

  /** Oldest first. Positions are consecutive, so an event is found by subtraction. */
  const events: AuditEventRecord[] = [];
  const eventIds = new Set<string>();
  let head: { seq: number; hash: string } | null = null;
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

  return {
    migrate: () => operation(() => undefined),
    schemaVersion: () => operation(latestSchemaVersion),
    close: () => {
      closed = true;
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
