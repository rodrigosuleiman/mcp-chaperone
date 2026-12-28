import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import { canonicalize, CanonicalizationError, fingerprint } from "../../../src/canonical/index.js";

/** The fingerprint of a call to `query` on `postgres` with the arguments a JSON text holds. */
function ofArguments(text: string): string {
  return fingerprint({ upstream: "postgres", tool: "query", arguments: JSON.parse(text) });
}

function problemOf(input: unknown): unknown {
  try {
    fingerprint(input as Parameters<typeof fingerprint>[0]);
  } catch (error) {
    expect(error).toBeInstanceOf(CanonicalizationError);
    return (error as CanonicalizationError).problem;
  }
  return "no error";
}

describe("fingerprint", () => {
  it("is the SHA-256 of the canonical JSON of upstream, tool and arguments", () => {
    // Digests computed with sha256sum over the text in the comment.
    // {"arguments":{},"tool":"query","upstream":"postgres"}
    expect(fingerprint({ upstream: "postgres", tool: "query", arguments: {} })).toBe(
      "e58bc542c6ca72910bdd504815bfea3264aae08988f66ffa2c832831c355d918",
    );
    // {"arguments":{"sql":"select 1"},"tool":"query","upstream":"postgres"}
    expect(ofArguments('{"sql":"select 1"}')).toBe(
      "7f16f377f103a21190c08e5a9cbc5462a2be696ada2628127afbb18d7693706a",
    );
  });

  it("hashes the UTF-8 bytes of the canonical text", () => {
    const call = { upstream: "db", tool: "écrire", arguments: { "😀": "é\n\ud800" } };
    const text = canonicalize(call);
    expect(text).toBe('{"arguments":{"😀":"é\\n\\ud800"},"tool":"écrire","upstream":"db"}');
    expect(fingerprint(call)).toBe(
      createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex"),
    );
    expect(fingerprint(call)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("is the same however the client wrote the arguments", () => {
    const expected = ofArguments('{"sql":"select 1","limit":100,"opts":{"a":[1,2],"b":null}}');
    expect(ofArguments('{"opts":{"b":null,"a":[1,2]},"limit":1e2,"sql":"select 1"}')).toBe(
      expected,
    );
    expect(
      ofArguments(' { "limit" : 100.0 , "sql" : "\\u0073elect 1", "opts": {"a":[1.0,2],"b":null}}'),
    ).toBe(expected);
    // A repeated key is the value the parser kept, which is what was evaluated.
    expect(
      ofArguments('{"sql":"drop","sql":"select 1","limit":100,"opts":{"a":[1,2],"b":null}}'),
    ).toBe(expected);
  });

  it("CJ-10 changes when the upstream changes", () => {
    const base = { upstream: "postgres", tool: "query", arguments: { sql: "select 1" } };
    expect(fingerprint({ ...base, upstream: "postgres-2" })).not.toBe(fingerprint(base));
    expect(fingerprint({ ...base, upstream: "Postgres" })).not.toBe(fingerprint(base));
    expect(fingerprint({ ...base, upstream: "" })).not.toBe(fingerprint(base));
  });

  it("CJ-11 changes when the tool changes", () => {
    const base = { upstream: "postgres", tool: "query", arguments: { sql: "select 1" } };
    expect(fingerprint({ ...base, tool: "Query" })).not.toBe(fingerprint(base));
    expect(fingerprint({ ...base, tool: "query " })).not.toBe(fingerprint(base));
    expect(fingerprint({ ...base, tool: "query\u200b" })).not.toBe(fingerprint(base));
    // Tool names that only normalization would make equal stay apart.
    expect(fingerprint({ ...base, tool: "caf\u00e9" })).not.toBe(
      fingerprint({ ...base, tool: "cafe\u0301" }),
    );
  });

  it("CJ-10 CJ-11 upstream, tool and arguments cannot stand in for each other", () => {
    const one = fingerprint({ upstream: "a", tool: "b", arguments: {} });
    expect(fingerprint({ upstream: "b", tool: "a", arguments: {} })).not.toBe(one);
    expect(fingerprint({ upstream: 'a","tool":"b', tool: "", arguments: {} })).not.toBe(one);
    expect(fingerprint({ upstream: "a", tool: "", arguments: { tool: "b" } })).not.toBe(one);
    expect(fingerprint({ upstream: "a", tool: "b", arguments: { upstream: "a" } })).not.toBe(one);
  });

  it("CJ-12 changes with one character of difference in an argument", () => {
    const base = ofArguments('{"sql":"select * from users where id = 1"}');
    expect(ofArguments('{"sql":"select * from users where id = 2"}')).not.toBe(base);
    expect(ofArguments('{"sql":"select * from users where id = 1 "}')).not.toBe(base);
    expect(ofArguments('{"sql":"Select * from users where id = 1"}')).not.toBe(base);
    expect(ofArguments('{"sql":"select * from users where id = 1\\u0000"}')).not.toBe(base);
    expect(ofArguments('{"sql":"select * from users where id\\u00a0= 1"}')).not.toBe(base);
    expect(ofArguments('{"sqL":"select * from users where id = 1"}')).not.toBe(base);
    // A surrogate without its pair is not the replacement character, nor another one.
    expect(ofArguments('{"sql":"\\ud800"}')).not.toBe(ofArguments('{"sql":"\\ufffd"}'));
    expect(ofArguments('{"sql":"\\ud800"}')).not.toBe(ofArguments('{"sql":"\\ud801"}'));
  });

  it("CJ-13 is the same for absent, null and empty arguments", () => {
    const empty = fingerprint({ upstream: "postgres", tool: "query", arguments: {} });
    expect(fingerprint({ upstream: "postgres", tool: "query" })).toBe(empty);
    expect(fingerprint({ upstream: "postgres", tool: "query", arguments: null })).toBe(empty);
    expect(fingerprint({ upstream: "postgres", tool: "query", arguments: undefined })).toBe(empty);
    expect(
      fingerprint({ upstream: "postgres", tool: "query", arguments: Object.create(null) }),
    ).toBe(empty);
    // But not for an argument that is null, or for anything else that is empty.
    expect(ofArguments('{"sql":null}')).not.toBe(empty);
    expect(ofArguments('{"":{}}')).not.toBe(empty);
  });

  it("CJ-14 tells a string from the number it spells", () => {
    expect(ofArguments('{"a":"1"}')).not.toBe(ofArguments('{"a":1}'));
    expect(ofArguments('{"a":"true"}')).not.toBe(ofArguments('{"a":true}'));
    expect(ofArguments('{"a":"null"}')).not.toBe(ofArguments('{"a":null}'));
    expect(ofArguments('{"a":[1]}')).not.toBe(ofArguments('{"a":1}'));
    expect(ofArguments('{"a":{}}')).not.toBe(ofArguments('{"a":[]}'));
    expect(ofArguments('{"a":0}')).not.toBe(ofArguments('{"a":false}'));
    expect(ofArguments('{"a":""}')).not.toBe(ofArguments('{"a":null}'));
    expect(ofArguments('{"1":"a"}')).not.toBe(ofArguments('{"a":"1"}'));
  });

  it("CJ-16 arguments with a __proto__ key are hashed as data", () => {
    const plain = ofArguments('{"sql":"select 1"}');
    const polluted = ofArguments('{"sql":"select 1","__proto__":{"admin":true}}');
    expect(polluted).not.toBe(plain);
    expect(polluted).not.toBe(ofArguments('{"sql":"select 1","__proto__":{"admin":false}}'));
    expect(polluted).toBe(ofArguments('{"__proto__":{"admin":true},"sql":"select 1"}'));
  });

  it.each<[string, unknown]>([
    ["an array", []],
    ["a string", "{}"],
    ["a number", 0],
    ["false", false],
    ["a date", new Date(0)],
    ["an object holding what is not data", { a: undefined }],
    [
      "an object that contains itself",
      ((): unknown => {
        const loop: Record<string, unknown> = {};
        loop["loop"] = loop;
        return loop;
      })(),
    ],
  ])("arguments that are %s have no fingerprint", (_name, value) => {
    const problem = problemOf({ upstream: "postgres", tool: "query", arguments: value });
    expect(problem).toBe(_name === "an object that contains itself" ? "cycle" : "not_json");
  });

  it.each<[string, unknown]>([
    ["no upstream", { tool: "query", arguments: {} }],
    ["no tool", { upstream: "postgres", arguments: {} }],
    ["an upstream that is not a string", { upstream: 1, tool: "query" }],
    ["a tool that is not a string", { upstream: "postgres", tool: ["query"] }],
    ["a tool that is null", { upstream: "postgres", tool: null }],
  ])("a call with %s has no fingerprint", (_name, input) => {
    expect(problemOf(input)).toBe("not_json");
  });

  it("reads nothing but upstream, tool and arguments, and changes none of them", () => {
    const call = Object.freeze({
      upstream: "postgres",
      tool: "query",
      arguments: Object.freeze({ sql: "select 1" }),
      actor: "someone",
    });
    expect(fingerprint(call)).toBe(ofArguments('{"sql":"select 1"}'));
    expect(call.arguments).toEqual({ sql: "select 1" });
  });
});
