import { describe, expect, it } from "vitest";

import { toolErrorResponse, toolErrorResult } from "../../../src/era/index.js";

const TEXT = "Blocked by policy: no rule allows this tool call.";

describe("toolErrorResult", () => {
  it("ER-11 has no resultType for a legacy request", () => {
    const result = toolErrorResult("legacy", TEXT);
    expect(result).toStrictEqual({ content: [{ type: "text", text: TEXT }], isError: true });
    expect(Object.hasOwn(result, "resultType")).toBe(false);
    expect(JSON.stringify(result)).toBe(
      `{"content":[{"type":"text","text":"${TEXT}"}],"isError":true}`,
    );
  });

  it("ER-11 says resultType complete for a modern request", () => {
    const result = toolErrorResult("modern", TEXT);
    expect(result).toStrictEqual({
      content: [{ type: "text", text: TEXT }],
      isError: true,
      resultType: "complete",
    });
    expect(JSON.stringify(result)).toBe(
      `{"content":[{"type":"text","text":"${TEXT}"}],"isError":true,"resultType":"complete"}`,
    );
  });

  it("always carries exactly one text block and isError true", () => {
    for (const era of ["legacy", "modern"] as const) {
      const result = toolErrorResult(era, "");
      expect(result.content).toHaveLength(1);
      expect(result.content[0]).toStrictEqual({ type: "text", text: "" });
      expect(result.isError).toBe(true);
    }
  });
});

describe("toolErrorResponse", () => {
  it("ER-11 wraps the result of the request's era in a response with the request's id", () => {
    expect(toolErrorResponse(7, "legacy", TEXT)).toStrictEqual({
      jsonrpc: "2.0",
      id: 7,
      result: { content: [{ type: "text", text: TEXT }], isError: true },
    });
    expect(toolErrorResponse("7", "modern", TEXT)).toStrictEqual({
      jsonrpc: "2.0",
      id: "7",
      result: { content: [{ type: "text", text: TEXT }], isError: true, resultType: "complete" },
    });
  });

  it("serializes to a single line whatever the text contains", () => {
    const line = JSON.stringify(toolErrorResponse(1, "modern", "first\nsecond\r\n\u2028third"));
    expect(line).not.toMatch(/[\r\n]/);
    expect(
      (JSON.parse(line) as { result: { content: { text: string }[] } }).result.content[0]?.text,
    ).toBe("first\nsecond\r\n\u2028third");
  });
});
