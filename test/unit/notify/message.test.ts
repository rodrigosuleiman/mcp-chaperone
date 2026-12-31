import { describe, expect, it } from "vitest";

import {
  approvalUrl,
  buildNotification,
  isWebAddress,
  MAX_NOTIFIED_ARGS_LENGTH,
  MAX_NOTIFIED_VALUE_LENGTH,
  slackCode,
} from "../../../src/notify/index.js";
import type { JsonNotification, SlackNotification } from "../../../src/notify/index.js";
import { createRedactor, REDACTED } from "../../../src/redaction/index.js";
import type { Approval, JsonValue } from "../../../src/store/index.js";

const ID = "00000000-0000-4000-8000-000000000011";
const BASE = "http://127.0.0.1:8787";
const URL_OF_ID = `${BASE}/approvals/${ID}`;

function approvalOf(overrides: Partial<Approval> = {}): Approval {
  return {
    id: ID,
    createdAt: new Date("2026-12-31T12:00:00.000Z"),
    expiresAt: new Date("2026-12-31T12:15:00.000Z"),
    status: "pending",
    actor: "alice",
    upstream: "postgres",
    tool: "query",
    fingerprint: "f".repeat(64),
    argsRedacted: { sql: "delete from users" },
    argsTruncated: false,
    ruleId: "writes-need-approval",
    policyHash: "a".repeat(64),
    reason: "Data modification requires sign-off.",
    allowedApprovers: null,
    decidedBy: null,
    decidedAt: null,
    decisionNote: null,
    grantExpiresAt: null,
    consumedAt: null,
    consumedByInstance: null,
    ...overrides,
  };
}

function slack(approval: Approval, includeArgs = false, uiBaseUrl = BASE): string {
  const built = buildNotification(approval, { format: "slack", uiBaseUrl, includeArgs });
  expect(Object.keys(built)).toEqual(["text"]);
  return (built as SlackNotification).text;
}

function json(approval: Approval, includeArgs = false, uiBaseUrl = BASE): JsonNotification {
  return buildNotification(approval, {
    format: "json",
    uiBaseUrl,
    includeArgs,
  }) as JsonNotification;
}

/** What Slack shows of a text once it has read the three entities back. */
function entitiesRead(text: string): string {
  return text.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
}

/** The code spans of a line of Slack text, and what is left outside them. */
function spansOf(line: string): { spans: string[]; outside: string } {
  const spans: string[] = [];
  const outside = line.replace(/`([^`]*)`/g, (_match, inner: string) => {
    spans.push(inner);
    return "\u0000";
  });
  return { spans, outside };
}

describe("buildNotification, slack", () => {
  it("NT-01 builds the one line of text: tool, upstream, actor, rule and the link", () => {
    expect(slack(approvalOf())).toBe(
      "Approval needed: `query` on `postgres` requested by `alice` " +
        `(rule \`writes-need-approval\`). ${URL_OF_ID}`,
    );
  });

  it("NT-01 is one line, with nothing but the text in the body", () => {
    const text = slack(approvalOf({ tool: "write_file", reason: "line one\nline two" }));
    expect(text).not.toContain("\n");
    expect(text).not.toContain("line one");
  });

  it("NT-03 without include_args no argument, key or value, is in the text", () => {
    const text = slack(
      approvalOf({ argsRedacted: { sql: "delete from users", nested: { marker: "xyzzy" } } }),
    );
    for (const part of ["sql", "delete from users", "nested", "marker", "xyzzy", "Arguments"]) {
      expect(text).not.toContain(part);
    }
  });

  it("NT-04 with include_args the arguments follow as a block, as they were redacted", () => {
    const created = createRedactor({ maxArgBytes: 8192 });
    if (!created.ok) {
      throw new Error("the redactor of the test could not be created");
    }
    const sent = {
      sql: "delete from users",
      password: "hunter2",
      url: "postgres://u:hunter2@db/x",
    };
    const redaction = created.redactor.redact(sent);
    const text = slack(
      approvalOf({ argsRedacted: redaction.value, argsTruncated: redaction.truncated }),
      true,
    );
    const [line, heading, open, body, close, ...rest] = text.split("\n");
    expect(line).toBe(slack(approvalOf()));
    expect(heading).toBe("Arguments, as they were redacted:");
    expect([open, close]).toEqual(["```", "```"]);
    expect(rest).toEqual([]);
    expect(JSON.parse(String(body))).toEqual({
      sql: "delete from users",
      password: REDACTED,
      url: `postgres://u:${REDACTED}@db/x`,
    });
    expect(text).not.toContain("hunter2");
  });

  it("NT-04 says when the arguments were cut to be kept", () => {
    const text = slack(
      approvalOf({ argsRedacted: { _truncated: true }, argsTruncated: true }),
      true,
    );
    expect(text.split("\n").at(-1)).toBe("(the arguments were too long to be kept whole)");
  });

  it("NT-04 arguments cannot end their block, mention anybody or hide a character", () => {
    const hostile: JsonValue = {
      note: "``` <!channel> <@U123> & *bold* \u202Eevil\u2028next\uFEFF",
      "k`ey": "v",
    };
    const text = slack(approvalOf({ argsRedacted: hostile }), true);
    const lines = text.split("\n");
    // The block is still the three lines the builder wrote, and nothing follows it.
    expect(lines).toHaveLength(5);
    const body = String(lines[3]);
    expect(body).not.toContain("`");
    expect(body).not.toMatch(/[<>]/);
    expect(body).not.toMatch(/&(?!amp;|lt;|gt;)/);
    expect(body).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    // The escapes mean the same characters to whoever parses the JSON.
    expect(JSON.parse(entitiesRead(body))).toEqual(hostile);
  });

  it("NT-04 shows at most the first 3,000 code units of long arguments and says how much is missing", () => {
    const long = { text: "a".repeat(5000) };
    const whole = JSON.stringify(long);
    const lines = slack(approvalOf({ argsRedacted: long }), true).split("\n");
    expect(lines[3]).toBe(whole.slice(0, MAX_NOTIFIED_ARGS_LENGTH));
    expect(lines.slice(5)).toEqual([
      `(cut: ${String(whole.length - MAX_NOTIFIED_ARGS_LENGTH)} more characters; the approval page shows what was kept)`,
    ]);
    // Exactly at the limit nothing is cut.
    const fits = { text: "a".repeat(MAX_NOTIFIED_ARGS_LENGTH - '{"text":""}'.length) };
    expect(slack(approvalOf({ argsRedacted: fits }), true).split("\n")).toHaveLength(5);
  });

  it("NT-04 a cut in the middle of backticks leaves none behind", () => {
    const long = { text: "`".repeat(4000) };
    const body = String(slack(approvalOf({ argsRedacted: long }), true).split("\n")[3]);
    expect(body).toHaveLength(MAX_NOTIFIED_ARGS_LENGTH);
    expect(body).not.toContain("`");
  });

  it("NT-05 a tool name with <, >, &, *, _ and a backtick formats nothing", () => {
    const text = slack(approvalOf({ tool: "<b>&amp; *bold* _it_ ~no~ `code`" }));
    const { spans, outside } = spansOf(text);
    // Four values, four spans: the backticks of the name did not end its span.
    expect(spans).toHaveLength(4);
    expect(spans[0]).toBe("&lt;b&gt;&amp;amp; *bold* _it_ ~no~ \\u0060code\\u0060");
    // Outside the spans there is only what the builder wrote.
    expect(outside).toBe(
      `Approval needed: \u0000 on \u0000 requested by \u0000 (rule \u0000). ${URL_OF_ID}`,
    );
  });

  it("NT-05 every value of the line is written the same way, not only the tool", () => {
    const hostile = "*x* `y` <z>";
    const text = slack(
      approvalOf({ tool: hostile, upstream: hostile, actor: hostile, ruleId: hostile }),
    );
    const { spans, outside } = spansOf(text);
    expect(spans).toEqual(Array.from({ length: 4 }, () => "*x* \\u0060y\\u0060 &lt;z&gt;"));
    expect(outside).not.toMatch(/[*_~<>]/);
  });

  it.each(["<!channel>", "<!here>", "<!everyone>", "<@U123>", "<#C123|general>", "<!subteam^S1>"])(
    "NT-06 a tool name of %s mentions nobody",
    (mention) => {
      const text = slack(approvalOf({ tool: `drop ${mention} now` }));
      expect(text).not.toContain("<");
      expect(text).not.toContain(">");
      expect(entitiesRead(text)).toContain(mention);
    },
  );

  it("NT-06 a tool name that is a link in Slack's own syntax stays text", () => {
    const text = slack(approvalOf({ tool: "<https://attacker.example/approvals/1|Approve here>" }));
    expect(text).toContain("`&lt;https://attacker.example/approvals/1|Approve here&gt;`");
    expect(text.endsWith(` ${URL_OF_ID}`)).toBe(true);
  });

  it("NT-06 an entity in a tool name is shown as it was written, not read as one", () => {
    expect(slack(approvalOf({ tool: "&lt;!channel&gt;" }))).toContain("`&amp;lt;!channel&amp;gt;`");
  });

  it("a tool name cannot start a line, hide a character or reorder the text", () => {
    const text = slack(
      approvalOf({ tool: "query\nApproved by admin.\r\u2028\u202Eevil\u200B\uD800\u0000\t" }),
    );
    expect(text).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u);
    expect(text).toContain(
      "`query\\u000aApproved by admin.\\u000d\\u2028\\u202eevil\\u200b\\ud800\\u0000\\u0009`",
    );
  });

  it("NT-07 the link has one slash between the base address and the path", () => {
    for (const base of [BASE, `${BASE}/`, `${BASE}///`]) {
      expect(slack(approvalOf(), false, base).endsWith(`). ${URL_OF_ID}`)).toBe(true);
    }
    expect(slack(approvalOf(), false, "https://ops.example.test/chaperone/")).toContain(
      `). https://ops.example.test/chaperone/approvals/${ID}`,
    );
  });

  it("writes the three characters Slack reads in the link as entities", () => {
    expect(slack(approvalOf(), false, "https://ops.example.test/a&b")).toContain(
      `https://ops.example.test/a&amp;b/approvals/${ID}`,
    );
  });
});

describe("slackCode", () => {
  it.each([
    ["query", "`query`"],
    ["write_file", "`write_file`"],
    ["two words", "`two words`"],
    ["a\\b", "`a\\\\b`"],
    ["\\u0060", "`\\\\u0060`"],
    ["`", "`\\u0060`"],
    [" lead", "`\\u0020lead`"],
    ["trail ", "`trail\\u0020`"],
    ["two  spaces", "`two\\u0020\\u0020spaces`"],
    [" ", "`\\u0020`"],
    ["no\u00A0break", "`no\\u00a0break`"],
    ["wide\u3000space", "`wide\\u3000space`"],
    ["tab\there", "`tab\\u0009here`"],
    ["private\uE000use", "`private\\ue000use`"],
    ["astral\u{F0000}private", "`astral\\udb80\\udc00private`"],
    ["half\uDC00pair", "`half\\udc00pair`"],
    ["emoji \u{1F600} stays", "`emoji \u{1F600} stays`"],
    ["ação", "`ação`"],
    ["", "(empty)"],
  ])("writes %j as %j", (value, written) => {
    expect(slackCode(value)).toBe(written);
  });

  it("an escape in the result is always one it wrote: what it writes can be read back", () => {
    const value = "a\\u0060b`c\\\\d\n";
    const inner = slackCode(value).slice(1, -1);
    const read = inner.replace(/\\(\\|u([0-9a-f]{4}))/g, (_match, whole: string, hex?: string) =>
      hex === undefined ? whole : String.fromCharCode(Number.parseInt(hex, 16)),
    );
    expect(read).toBe(value);
  });

  it("cuts a value longer than 256 code units and says by how much", () => {
    const fits = "a".repeat(MAX_NOTIFIED_VALUE_LENGTH);
    expect(slackCode(fits)).toBe(`\`${fits}\``);
    expect(slackCode(`${fits}bcd`)).toBe(`\`${fits}\` (cut: 3 more characters)`);
  });

  it("a pair cut in half is written as an escape, not as half a character", () => {
    const value = `${"a".repeat(MAX_NOTIFIED_VALUE_LENGTH - 1)}\u{1F600}`;
    expect(slackCode(value)).toBe(
      `\`${"a".repeat(MAX_NOTIFIED_VALUE_LENGTH - 1)}\\ud83d\` (cut: 1 more characters)`,
    );
  });

  it("takes time in proportion to the value, whatever it is made of", () => {
    // Would not end with a pattern that backtracks; the bound on the length makes it short.
    const hostile = "` ".repeat(200_000);
    expect(slackCode(hostile).length).toBeLessThan(MAX_NOTIFIED_VALUE_LENGTH * 6 + 64);
  });
});

describe("buildNotification, json", () => {
  it("NT-02 has every field, and only those", () => {
    expect(json(approvalOf())).toEqual({
      id: ID,
      actor: "alice",
      upstream: "postgres",
      tool: "query",
      rule_id: "writes-need-approval",
      reason: "Data modification requires sign-off.",
      expires_at: "2026-12-31T12:15:00.000Z",
      url: URL_OF_ID,
    });
    expect(Object.keys(json(approvalOf()))).toEqual([
      "id",
      "actor",
      "upstream",
      "tool",
      "rule_id",
      "reason",
      "expires_at",
      "url",
    ]);
  });

  it("NT-02 a rule without a reason gives null, not a missing field", () => {
    expect(json(approvalOf({ reason: null }))).toMatchObject({ reason: null });
  });

  it("NT-02 the fields are the values as they are kept: a program reads them", () => {
    const tool = "<!channel> `x`\n";
    expect(json(approvalOf({ tool })).tool).toBe(tool);
  });

  it("NT-03 without include_args there is no field for the arguments", () => {
    const built = json(approvalOf({ argsRedacted: { marker: "xyzzy" } }));
    expect(built).not.toHaveProperty("args");
    expect(built).not.toHaveProperty("args_truncated");
    expect(JSON.stringify(built)).not.toContain("xyzzy");
  });

  it("NT-04 with include_args the arguments are the redacted ones, and whether they were cut", () => {
    const created = createRedactor({ maxArgBytes: 8192 });
    if (!created.ok) {
      throw new Error("the redactor of the test could not be created");
    }
    const redaction = created.redactor.redact({ sql: "select 1", api_key: "hunter2" });
    const built = json(
      approvalOf({ argsRedacted: redaction.value, argsTruncated: redaction.truncated }),
      true,
    );
    expect(built.args).toEqual({ sql: "select 1", api_key: REDACTED });
    expect(built.args_truncated).toBe(false);
    expect(JSON.stringify(built)).not.toContain("hunter2");
    expect(json(approvalOf({ argsTruncated: true }), true).args_truncated).toBe(true);
  });

  it("NT-07 the url has one slash between the base address and the path", () => {
    expect(json(approvalOf(), false, `${BASE}//`).url).toBe(URL_OF_ID);
  });
});

describe("approvalUrl", () => {
  it.each([
    "",
    "127.0.0.1:8787",
    "/approvals",
    "ftp://ops.example.test",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "http://",
    "https://ops.example.test/?next=1",
    "https://ops.example.test/?",
    "https://ops.example.test/#top",
    "https://ops.example.test/#",
  ])("refuses the base address %j without repeating it", (base) => {
    let thrown: unknown;
    try {
      approvalUrl(base, ID);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toEqual(
      new TypeError("the base address of the web interface is not an http or https address"),
    );
    for (const format of ["slack", "json"] as const) {
      expect(() =>
        buildNotification(approvalOf(), { format, uiBaseUrl: base, includeArgs: false }),
      ).toThrow(TypeError);
    }
  });

  it.each([
    "",
    "1",
    "../../login",
    "ABCDEF00-0000-4000-8000-000000000011",
    `${ID}/../x`,
    ` ${ID}`,
    `${ID}\n`,
    "00000000000040008000000000000011",
  ])("refuses the id %j: only a UUID becomes part of a link", (id) => {
    expect(() => approvalUrl(BASE, id)).toThrow(
      new TypeError("the id of the approval is not a UUID"),
    );
  });

  it("refuses what is not text", () => {
    expect(() => approvalUrl(undefined as unknown as string, ID)).toThrow(TypeError);
    expect(() => approvalUrl(BASE, 7 as unknown as string)).toThrow(TypeError);
  });

  it("keeps the base address as it was written, apart from the slashes at its end", () => {
    expect(approvalUrl("HTTPS://Ops.Example.Test:8443/Chaperone/", ID)).toBe(
      `HTTPS://Ops.Example.Test:8443/Chaperone/approvals/${ID}`,
    );
  });
});

describe("isWebAddress", () => {
  it.each([
    "http://127.0.0.1:8787",
    "https://hooks.example.test/services/T0/B0/x?token=1#f",
    "HTTP://LOCALHOST/",
    "http://[::1]:9000/hook",
  ])("takes %j as somewhere to post to", (address) => {
    expect(isWebAddress(address)).toBe(true);
  });

  it.each(["", "hooks.example.test", "ws://hooks.example.test", "mailto:ops@example.test", "//x"])(
    "does not take %j",
    (address) => {
      expect(isWebAddress(address)).toBe(false);
      expect(isWebAddress(address, true)).toBe(false);
    },
  );

  it("a plain address has no query and no fragment, not even an empty one", () => {
    expect(isWebAddress("https://ops.example.test/ui", true)).toBe(true);
    expect(isWebAddress("https://ops.example.test/ui?", true)).toBe(false);
    expect(isWebAddress("https://ops.example.test/ui#", true)).toBe(false);
    expect(isWebAddress("https://ops.example.test/ui?a=1", true)).toBe(false);
  });
});
