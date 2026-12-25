import { describe, expect, it, vi } from "vitest";

import { LOG_LEVELS } from "../../../src/config/index.js";
import { createLogger, DEFAULT_MAX_LOG_BACKLOG_BYTES } from "../../../src/logging/index.js";

function setup(level: (typeof LOG_LEVELS)[number] = "trace"): {
  lines: string[];
  logger: ReturnType<ReturnType<typeof createLogger>>;
  factory: ReturnType<typeof createLogger>;
} {
  const lines: string[] = [];
  const factory = createLogger({
    level,
    instance: "instance-1",
    write: (line) => lines.push(line),
    now: () => 1234,
  });
  return { lines, logger: factory("proxy"), factory };
}

describe("createLogger", () => {
  it("writes one JSON line per record, with the fixed fields first and in order", () => {
    const { lines, logger } = setup();
    logger.info({ reason: "batch", bytes: 12 }, "message dropped");

    expect(lines).toEqual([
      '{"level":"info","time":1234,"instance":"instance-1","component":"proxy","reason":"batch","bytes":12,"msg":"message dropped"}\n',
    ]);
  });

  it("writes the level as its name, for every level", () => {
    const { lines, logger } = setup();
    for (const level of LOG_LEVELS) {
      logger[level]("x");
    }
    expect(lines.map((line) => (JSON.parse(line) as { level: string }).level)).toEqual([
      ...LOG_LEVELS,
    ]);
  });

  it.each(LOG_LEVELS.map((level, index) => [level, LOG_LEVELS.slice(index)] as const))(
    "at level %s writes exactly the records of that level and above",
    (level, expected) => {
      const { lines, logger } = setup(level);
      for (const each of LOG_LEVELS) {
        logger[each]("x");
      }
      expect(lines.map((line) => (JSON.parse(line) as { level: string }).level)).toEqual(expected);
    },
  );

  it("names the component of each logger and shares the instance", () => {
    const { lines, factory } = setup();
    factory("run").warn("a");
    factory("proxy").warn("b");
    expect(lines.map((line) => JSON.parse(line) as unknown)).toEqual([
      { level: "warn", time: 1234, instance: "instance-1", component: "run", msg: "a" },
      { level: "warn", time: 1234, instance: "instance-1", component: "proxy", msg: "b" },
    ]);
  });

  it("adds no host name or process id", () => {
    const { lines, logger } = setup();
    logger.error("x");
    expect(Object.keys(JSON.parse(lines[0] ?? "{}") as object)).toEqual([
      "level",
      "time",
      "instance",
      "component",
      "msg",
    ]);
  });

  it("keeps a record on one line whatever the text holds", () => {
    const { lines, logger } = setup();
    logger.info({ note: 'a\nb\r"c"\u2028' }, "multi\nline");
    expect(lines).toHaveLength(1);
    expect(lines[0]?.endsWith("\n")).toBe(true);
    expect(lines[0]?.slice(0, -1)).not.toMatch(/[\n\r]/);
    expect(JSON.parse(lines[0] ?? "")).toMatchObject({
      note: 'a\nb\r"c"\u2028',
      msg: "multi\nline",
    });
  });

  it("uses the system clock by default", () => {
    const lines: string[] = [];
    const clock = vi.spyOn(Date, "now").mockReturnValue(4242);
    try {
      createLogger({ level: "info", instance: "i", write: (line) => lines.push(line) })("x").info(
        "y",
      );
    } finally {
      clock.mockRestore();
    }
    expect(JSON.parse(lines[0] ?? "{}")).toMatchObject({ time: 4242 });
  });
});

describe("createLogger: a reader that does not keep up", () => {
  function backlogged(maxBacklogBytes?: number): {
    lines: string[];
    waiting: { bytes: number };
    logger: ReturnType<ReturnType<typeof createLogger>>;
  } {
    const lines: string[] = [];
    const waiting = { bytes: 0 };
    const logger = createLogger({
      level: "info",
      instance: "instance-1",
      write: (line) => lines.push(line),
      backlog: () => waiting.bytes,
      ...(maxBacklogBytes === undefined ? {} : { maxBacklogBytes }),
      now: () => 1234,
    })("proxy");
    return { lines, waiting, logger };
  }

  it("writes records while the backlog is at or below the limit", () => {
    const { lines, waiting, logger } = backlogged(100);
    logger.info("a");
    waiting.bytes = 100;
    logger.info("b");
    expect(lines).toHaveLength(2);
  });

  it("drops records while the backlog is above the limit, however many there are", () => {
    const { lines, waiting, logger } = backlogged(100);
    waiting.bytes = 101;
    for (let count = 0; count < 10_000; count += 1) {
      logger.warn({ count }, "message dropped");
    }
    expect(lines).toEqual([]);
  });

  it("says how many records were lost before the next one that gets through", () => {
    const { lines, waiting, logger } = backlogged(100);
    logger.info("before");
    waiting.bytes = 5000;
    logger.warn("lost 1");
    logger.error("lost 2");
    logger.info("lost 3");
    waiting.bytes = 0;
    logger.info("after");
    logger.info("later");

    expect(lines.map((line) => JSON.parse(line) as unknown)).toEqual([
      { level: "info", time: 1234, instance: "instance-1", component: "proxy", msg: "before" },
      {
        level: "warn",
        time: 1234,
        instance: "instance-1",
        component: "logging",
        dropped: 3,
        msg: "log records were dropped because stderr was not being read",
      },
      { level: "info", time: 1234, instance: "instance-1", component: "proxy", msg: "after" },
      { level: "info", time: 1234, instance: "instance-1", component: "proxy", msg: "later" },
    ]);
    for (const line of lines) {
      expect(line.endsWith("\n")).toBe(true);
      expect(line.slice(0, -1)).not.toContain("\n");
    }
  });

  it("does not count records below the configured level as lost", () => {
    const { lines, waiting, logger } = backlogged(100);
    waiting.bytes = 5000;
    logger.debug("not written anyway");
    waiting.bytes = 0;
    logger.info("after");
    expect(lines).toHaveLength(1);
  });

  it("allows a megabyte of backlog by default", () => {
    expect(DEFAULT_MAX_LOG_BACKLOG_BYTES).toBe(1_048_576);
    const { lines, waiting, logger } = backlogged();
    waiting.bytes = DEFAULT_MAX_LOG_BACKLOG_BYTES;
    logger.info("kept");
    waiting.bytes = DEFAULT_MAX_LOG_BACKLOG_BYTES + 1;
    logger.info("dropped");
    expect(lines).toHaveLength(1);
  });
});
