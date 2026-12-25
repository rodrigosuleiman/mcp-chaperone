import { describe, expect, it } from "vitest";

import {
  errorResponse,
  INVALID_REQUEST,
  METHOD_NOT_FOUND,
  NOT_FORWARDED,
  PARSE_ERROR,
  TOO_MANY_PENDING,
  UPSTREAM_EXITED,
} from "../../../src/proxy/index.js";

describe("gateway errors", () => {
  it("use standard JSON-RPC codes with fixed text", () => {
    expect(PARSE_ERROR).toEqual({ code: -32700, message: "Parse error" });
    expect(INVALID_REQUEST).toEqual({ code: -32600, message: "Invalid Request" });
    expect(METHOD_NOT_FOUND).toEqual({ code: -32601, message: "Method not found" });
    expect(UPSTREAM_EXITED).toEqual({ code: -32603, message: "upstream exited" });
    expect(TOO_MANY_PENDING).toEqual({ code: -32603, message: "too many pending requests" });
    expect(NOT_FORWARDED).toEqual({ code: -32603, message: "request could not be forwarded" });
  });

  it("never use a code from the ranges the protocol reserves", () => {
    for (const error of [
      PARSE_ERROR,
      INVALID_REQUEST,
      METHOD_NOT_FOUND,
      UPSTREAM_EXITED,
      TOO_MANY_PENDING,
      NOT_FORWARDED,
    ]) {
      expect(error.code < -32099 || error.code > -32000).toBe(true);
    }
  });

  it("builds a response with exactly jsonrpc, id and error, and no data", () => {
    expect(JSON.stringify(errorResponse(7, UPSTREAM_EXITED))).toBe(
      '{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"upstream exited"}}',
    );
    expect(JSON.stringify(errorResponse("a", INVALID_REQUEST))).toBe(
      '{"jsonrpc":"2.0","id":"a","error":{"code":-32600,"message":"Invalid Request"}}',
    );
    expect(JSON.stringify(errorResponse(null, PARSE_ERROR))).toBe(
      '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}',
    );
  });

  it("copies the error, so a response cannot alter the shared constant", () => {
    const response = errorResponse(1, PARSE_ERROR);
    expect(response.error).not.toBe(PARSE_ERROR);
  });
});
