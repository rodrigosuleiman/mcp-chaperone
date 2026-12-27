import { watch as watchWithNode } from "node:fs";
import { dirname } from "node:path";

import type { PolicyReload } from "./reload.js";

/** How long the policy file's directory has to stay quiet before the file is read again. */
export const RELOAD_DEBOUNCE_MS = 250;

/**
 * Longest a change waits to be read, however busy the directory is. Without
 * it, something that keeps writing next to the policy file could put a
 * stricter policy off forever.
 */
export const MAX_RELOAD_DELAY_MS = 2_000;

/** A directory being watched. */
export interface DirectoryWatch {
  readonly close: () => void;
}

/**
 * Starts watching a directory. `onChange` is called for anything that
 * happens to an entry of it; `onError` when watching stops working.
 *
 * @throws when the directory cannot be watched.
 */
export type WatchDirectory = (
  directory: string,
  onChange: () => void,
  onError: () => void,
) => DirectoryWatch;

/** The part of `setTimeout` and `clearTimeout` that is used. */
export interface Timers {
  readonly set: (callback: () => void, delayMs: number) => unknown;
  readonly clear: (timer: unknown) => void;
}

/** The part of an `fs.FSWatcher` that is used. */
interface NodeWatcher {
  on(event: "error", listener: () => void): unknown;
  close(): void;
}

/**
 * Watches a directory with `fs.watch`. The watcher does not keep the process
 * alive.
 */
export function nodeDirectoryWatcher(
  watch: (
    directory: string,
    options: { persistent: false },
    listener: () => void,
  ) => NodeWatcher = watchWithNode,
): WatchDirectory {
  return (directory, onChange, onError) => {
    const watcher = watch(directory, { persistent: false }, () => {
      onChange();
    });
    watcher.on("error", () => {
      onError();
    });
    return {
      close: () => {
        watcher.close();
      },
    };
  };
}

const NODE_TIMERS: Timers = {
  set: (callback, delayMs) => {
    const timer = setTimeout(callback, delayMs);
    // A reload that is due never keeps the process from ending.
    timer.unref();
    return timer;
  },
  clear: (timer) => {
    clearTimeout(timer as NodeJS.Timeout);
  },
};

export interface PolicyWatchOptions {
  /** Path of the policy file. Its directory is what is watched. */
  readonly path: string;
  /**
   * Reads the file again and replaces the policy in force when the file
   * holds another valid one. Must not throw.
   */
  readonly check: () => PolicyReload;
  /**
   * Told what became of each read of the file, except that a rejection is
   * reported once: reading the same broken file again says nothing new.
   */
  readonly onReload: (reload: PolicyReload) => void;
  /** Told, once, that the directory can no longer be watched. The policy in force stays in force. */
  readonly onWatchFailed: () => void;
  /** Default: {@link RELOAD_DEBOUNCE_MS}. */
  readonly debounceMs?: number;
  /** Default: {@link MAX_RELOAD_DELAY_MS}. */
  readonly maxDelayMs?: number;
  /** Default: `fs.watch`. */
  readonly watchDirectory?: WatchDirectory;
  /** Default: `setTimeout` and `clearTimeout`. */
  readonly timers?: Timers;
}

export interface PolicyWatch {
  /** Stops watching. Nothing is read or reported afterwards. */
  readonly close: () => void;
}

/**
 * Reads the policy file again whenever something changes in its directory.
 *
 * - The directory is watched, not the file: an editor or a deployment that
 *   writes a new file and renames it over the old one, a file that is deleted
 *   and created again, and a symbolic link that is pointed somewhere else are
 *   all seen.
 * - Changes are collected: the file is read once the directory has been
 *   quiet for `debounceMs`, and at the latest `maxDelayMs` after the first
 *   change that has not been read yet. Any number of changes in that time
 *   cost one read.
 * - The file is also read once right after watching starts, so that a change
 *   made between loading the policy and watching for changes is not missed.
 * - At most two timers and one description of the last rejection are kept,
 *   however many changes arrive.
 *
 * @throws when the directory cannot be watched.
 */
export function watchPolicyFile(options: PolicyWatchOptions): PolicyWatch {
  const debounceMs = options.debounceMs ?? RELOAD_DEBOUNCE_MS;
  const maxDelayMs = options.maxDelayMs ?? MAX_RELOAD_DELAY_MS;
  const timers = options.timers ?? NODE_TIMERS;
  const watchDirectory = options.watchDirectory ?? nodeDirectoryWatcher();

  let closed = false;
  let quiet: unknown;
  let deadline: unknown;
  let pending = false;
  let lastRejection: string | undefined;

  const check = (): void => {
    timers.clear(quiet);
    timers.clear(deadline);
    pending = false;
    const reload = options.check();
    if (reload.outcome !== "rejected") {
      lastRejection = undefined;
      options.onReload(reload);
      return;
    }
    const rejection = JSON.stringify([reload.reason, reload.problemCount, reload.problems]);
    if (rejection !== lastRejection) {
      lastRejection = rejection;
      options.onReload(reload);
    }
  };

  const changed = (): void => {
    if (closed) {
      return;
    }
    if (pending) {
      timers.clear(quiet);
    } else {
      pending = true;
      deadline = timers.set(check, maxDelayMs);
    }
    quiet = timers.set(check, debounceMs);
  };

  const stopWatching = (): void => {
    // Closing is best effort: a watcher that already failed may refuse.
    try {
      watch.close();
    } catch {
      // Nothing to release.
    }
  };

  let failed = false;
  const watch = watchDirectory(dirname(options.path), changed, () => {
    if (closed || failed) {
      return;
    }
    failed = true;
    stopWatching();
    options.onWatchFailed();
  });
  changed();

  return {
    close: () => {
      if (closed) {
        return;
      }
      closed = true;
      timers.clear(quiet);
      timers.clear(deadline);
      if (!failed) {
        stopWatching();
      }
    },
  };
}
