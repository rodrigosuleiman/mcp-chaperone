import { describe, expect, it } from "vitest";

import {
  canonicalize,
  CanonicalizationError,
  MAX_CANONICAL_LENGTH,
} from "../../../src/canonical/index.js";

/** The canonical form of what a JSON text holds. */
function ofText(text: string): string {
  return canonicalize(JSON.parse(text));
}

/** The problem a value is refused for. */
function problemOf(value: unknown, maxLength?: number): unknown {
  try {
    canonicalize(value, maxLength === undefined ? {} : { maxLength });
  } catch (error) {
    expect(error).toBeInstanceOf(CanonicalizationError);
    return (error as CanonicalizationError).problem;
  }
  return "no error";
}

/** The double with these bits, written as sixteen hexadecimal digits. */
function double(bits: string): number {
  const view = new DataView(new ArrayBuffer(8));
  view.setBigUint64(0, BigInt(`0x${bits}`));
  return view.getFloat64(0);
}

describe("canonicalize: one text for one value", () => {
  it("CJ-01 keys in different orders give the same text", () => {
    const expected = '{"a":1,"b":2,"c":3}';
    expect(ofText('{"a":1,"b":2,"c":3}')).toBe(expected);
    expect(ofText('{"c":3,"b":2,"a":1}')).toBe(expected);
    expect(ofText('{"b":2,"c":3,"a":1}')).toBe(expected);
  });

  it("CJ-02 arrays keep their order", () => {
    expect(ofText("[3,1,2]")).toBe("[3,1,2]");
    expect(ofText('["b","a",["d","c"]]')).toBe('["b","a",["d","c"]]');
    expect(ofText("[3,1,2]")).not.toBe(ofText("[1,2,3]"));
  });

  it("CJ-03 there is no white space in the text", () => {
    const text = ofText(' {\n\t"a" : [ 1 , 2 , { "b" : null } ] ,\r\n "c" : "d" } ');
    expect(text).toBe('{"a":[1,2,{"b":null}],"c":"d"}');
    // White space inside a string is data and stays.
    expect(ofText('{ "a b" : " c\\td " }')).toBe('{"a b":" c\\td "}');
  });

  it("CJ-04 numbers are written in one way, whatever the spelling", () => {
    expect(ofText("1.0")).toBe("1");
    expect(ofText("1")).toBe("1");
    expect(ofText("1e0")).toBe("1");
    expect(ofText("1e2")).toBe("100");
    expect(ofText("1E+2")).toBe("100");
    expect(ofText("100")).toBe("100");
    expect(ofText("100.000")).toBe("100");
    expect(ofText("0.10")).toBe("0.1");
    expect(ofText("1e21")).toBe("1e+21");
    expect(ofText("0.0000001")).toBe("1e-7");
    // A number a double cannot hold is the double it was read as.
    expect(ofText("9007199254740993")).toBe("9007199254740992");
  });

  it("CJ-04 a number too large for a double is refused, not written as null", () => {
    expect(problemOf(JSON.parse("1e400"))).toBe("not_json");
    expect(problemOf(JSON.parse("[-1e400]"))).toBe("not_json");
  });

  it("CJ-04 the negative zero is written as zero", () => {
    expect(ofText("-0")).toBe("0");
    expect(ofText("-0.0")).toBe("0");
    expect(ofText("0")).toBe("0");
    expect(canonicalize(-0)).toBe("0");
    expect(ofText('{"a":[-0]}')).toBe(ofText('{"a":[0]}'));
  });

  it("CJ-05 equivalent escapes give the same text", () => {
    expect(ofText('"\\u0041"')).toBe('"A"');
    expect(ofText('"A"')).toBe('"A"');
    expect(ofText('"\\u00e9"')).toBe('"é"');
    expect(ofText('"\\/"')).toBe('"/"');
    expect(ofText('"\\u000a"')).toBe('"\\n"');
    expect(ofText('"\\u000A"')).toBe(ofText('"\\n"'));
    expect(ofText('"\\ud83d\\ude00"')).toBe('"😀"');
    // In keys too.
    expect(ofText('{"\\u0061":1}')).toBe('{"a":1}');
  });

  it("CJ-05 a string is written with the fewest escapes JSON allows", () => {
    const controls = String.fromCharCode(...Array.from({ length: 0x20 }, (_, code) => code));
    expect(canonicalize(controls)).toBe(
      '"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r' +
        "\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019" +
        '\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f"',
    );
    expect(canonicalize('"\\/')).toBe('"\\"\\\\/"');
    // Nothing else is escaped: not DEL, not the line separators, not what HTML cares about.
    expect(canonicalize("\u007f\u2028\u2029<>&'\u00a0\ufeff")).toBe(
      '"\u007f\u2028\u2029<>&\'\u00a0\ufeff"',
    );
  });

  it("CJ-05 a surrogate without its pair is escaped, and differs from any other string", () => {
    expect(ofText('"\\ud800"')).toBe('"\\ud800"');
    expect(ofText('"a\\udfffb"')).toBe('"a\\udfffb"');
    expect(ofText('{"\\ud800":1}')).toBe('{"\\ud800":1}');
    // The six characters of the escape, as data, are another string.
    expect(ofText('"\\\\ud800"')).toBe('"\\\\ud800"');
    expect(ofText('"\\ud800"')).not.toBe(ofText('"\\ud801"'));
    expect(ofText('"\\ud800"')).not.toBe(ofText('"\\ufffd"'));
  });

  it("CJ-06 keys are sorted by UTF-16 code unit", () => {
    // U+1F600 is written d83d de00, which sorts before U+FB33 although its code point is larger.
    expect(ofText('{"\\ufb33":1,"\\ud83d\\ude00":2,"z":3,"é":4,"Z":5,"":6,"10":7,"9":8}')).toBe(
      '{"":6,"10":7,"9":8,"Z":5,"z":3,"é":4,"😀":2,"\ufb33":1}',
    );
    // A longer key comes after its own prefix; upper case before lower case.
    expect(ofText('{"ab":1,"a":2,"B":3,"aB":4}')).toBe('{"B":3,"a":2,"aB":4,"ab":1}');
    // Keys that look like array indexes are not put first in number order.
    expect(ofText('{"b":1,"2":2,"10":3,"a":4}')).toBe('{"10":3,"2":2,"a":4,"b":1}');
  });

  it("CJ-07 nested objects are sorted at every depth", () => {
    expect(ofText('{"b":{"d":1,"c":[{"f":1,"e":{"h":1,"g":2}}]},"a":{"z":1,"y":2}}')).toBe(
      '{"a":{"y":2,"z":1},"b":{"c":[{"e":{"g":2,"h":1},"f":1}],"d":1}}',
    );
  });

  it("CJ-08 an empty object and an empty array are different", () => {
    expect(ofText("{}")).toBe("{}");
    expect(ofText("[]")).toBe("[]");
    expect(ofText('{"a":{}}')).not.toBe(ofText('{"a":[]}'));
    expect(ofText("[[]]")).toBe("[[]]");
    expect(ofText("[{}]")).toBe("[{}]");
  });

  it("CJ-09 null, false, zero and the empty string are different", () => {
    const texts = ["null", "false", "0", '""'].map(ofText);
    expect(texts).toEqual(["null", "false", "0", '""']);
    expect(new Set(texts).size).toBe(4);
    expect(ofText("true")).toBe("true");
    // Nor is any of them the same as its text in a string.
    expect(ofText('"null"')).toBe('"null"');
    expect(ofText('"0"')).not.toBe(ofText("0"));
    expect(ofText('{"a":null}')).not.toBe(ofText("{}"));
  });

  it("CJ-16 a __proto__ key is written as data", () => {
    const parsed: unknown = JSON.parse('{"b":1,"__proto__":{"admin":true},"a":2}');
    expect(canonicalize(parsed)).toBe('{"__proto__":{"admin":true},"a":2,"b":1}');
    expect(ofText('{"constructor":{"prototype":1},"toString":2,"hasOwnProperty":3}')).toBe(
      '{"constructor":{"prototype":1},"hasOwnProperty":3,"toString":2}',
    );
    // An object without the key does not get one from its prototype.
    expect(canonicalize({})).toBe("{}");
    expect(canonicalize(Object.create(null))).toBe("{}");
    expect(({} as { admin?: unknown }).admin).toBeUndefined();
  });

  it("CJ-16 inherited members are not written, and a toJSON member is data", () => {
    const prototype = Object.prototype as { inherited?: unknown };
    prototype.inherited = "leak";
    try {
      expect(canonicalize({ a: 1 })).toBe('{"a":1}');
      expect(canonicalize([{ a: 1 }])).toBe('[{"a":1}]');
    } finally {
      delete prototype.inherited;
    }
    expect(ofText('{"toJSON":"x","a":1}')).toBe('{"a":1,"toJSON":"x"}');
  });
});

describe("canonicalize: the vectors of RFC 8785", () => {
  it("CJ-15 the sample object of section 3.2.2", () => {
    const input = String.raw`{
      "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
      "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
      "literals": [null, true, false]
    }`;
    expect(ofText(input)).toBe(
      String.raw`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
    );
  });

  it("CJ-15 the property sorting sample of section 3.2.3", () => {
    const input = String.raw`{
      "\u20ac": "Euro Sign",
      "\r": "Carriage Return",
      "\ufb33": "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      "\ud83d\ude00": "Emoji: Grinning Face",
      "\u0080": "Control",
      "\u00f6": "Latin Small Letter O With Diaeresis"
    }`;
    const values = [...ofText(input).matchAll(/:"([^"]*)"/g)].map((match) => match[1]);
    expect(values).toEqual([
      "Carriage Return",
      "One",
      "Control",
      "Latin Small Letter O With Diaeresis",
      "Euro Sign",
      "Emoji: Grinning Face",
      "Hebrew Letter Dalet With Dagesh",
    ]);
    expect(ofText(input).startsWith(String.raw`{"\r":"Carriage Return","1":"One","`)).toBe(true);
  });

  it.each([
    ["0000000000000000", "0"],
    ["8000000000000000", "0"],
    ["0000000000000001", "5e-324"],
    ["8000000000000001", "-5e-324"],
    ["7fefffffffffffff", "1.7976931348623157e+308"],
    ["ffefffffffffffff", "-1.7976931348623157e+308"],
    ["4340000000000000", "9007199254740992"],
    ["c340000000000000", "-9007199254740992"],
    ["4430000000000000", "295147905179352830000"],
    ["44b52d02c7e14af5", "9.999999999999997e+22"],
    ["44b52d02c7e14af6", "1e+23"],
    ["44b52d02c7e14af7", "1.0000000000000001e+23"],
    ["444b1ae4d6e2ef4e", "999999999999999700000"],
    ["444b1ae4d6e2ef4f", "999999999999999900000"],
    ["444b1ae4d6e2ef50", "1e+21"],
    ["3eb0c6f7a0b5ed8c", "9.999999999999997e-7"],
    ["3eb0c6f7a0b5ed8d", "0.000001"],
    ["41b3de4355555553", "333333333.3333332"],
    ["41b3de4355555554", "333333333.33333325"],
    ["41b3de4355555555", "333333333.3333333"],
    ["41b3de4355555556", "333333333.3333334"],
    ["41b3de4355555557", "333333333.33333343"],
    ["becbf647612f3696", "-0.0000033333333333333333"],
    ["43143ff3c1cb0959", "1424953923781206.2"],
  ])("CJ-15 the double %s of appendix B is written as %s", (bits, expected) => {
    expect(canonicalize(double(bits))).toBe(expected);
    // And the text reads back as the same double.
    expect(Object.is(Number(expected), double(bits)) || double(bits) === 0).toBe(true);
  });

  it.each([
    ["7fffffffffffffff", "NaN"],
    ["7ff0000000000000", "Infinity"],
    ["fff0000000000000", "-Infinity"],
  ])("CJ-15 the double %s of appendix B (%s) is an error", (bits) => {
    expect(problemOf(double(bits))).toBe("not_json");
  });
});

/** An array whose second item was never set. */
const withHole: unknown[] = [1, 2, 3];
// eslint-disable-next-line @typescript-eslint/no-array-delete -- the hole is the point
delete withHole[1];

/** An instance of a class, which is not a plain object. */
class Point {
  readonly x = 1;
}

describe("canonicalize: what is not data is refused", () => {
  it.each<[string, unknown]>([
    ["undefined", undefined],
    ["undefined in an array", [1, undefined]],
    ["undefined as a member", { a: undefined }],
    ["a hole in an array", withHole],
    ["a sparse array", new Array(3)],
    ["NaN", { a: [Number.NaN] }],
    ["a bigint", 10n],
    ["a function", () => 1],
    ["a symbol", Symbol("s")],
    ["a date", new Date(0)],
    ["a map", new Map([["a", 1]])],
    ["a set", [new Set([1])]],
    ["a boxed string", new String("a")],
    ["a boxed number", { a: new Number(1) }],
    ["a typed array", new Uint8Array(2)],
    ["a class instance", new Point()],
    ["an object with another prototype", Object.create({ inherited: 1 })],
    ["an error", new Error("x")],
    ["a regular expression", /a/],
  ])("%s", (_name, value) => {
    expect(problemOf(value)).toBe("not_json");
  });

  it("an accessor is never called", () => {
    let calls = 0;
    const withGetter = {
      a: 1,
      get secret(): string {
        calls += 1;
        return "x";
      },
    };
    expect(problemOf(withGetter)).toBe("not_json");
    expect(problemOf([withGetter])).toBe("not_json");
    expect(calls).toBe(0);
  });

  it("a toJSON method is never called", () => {
    let calls = 0;
    const value = {
      a: 1,
      toJSON(): unknown {
        calls += 1;
        return { a: 2 };
      },
    };
    expect(problemOf(value)).toBe("not_json");
    expect(calls).toBe(0);
  });

  it("members that are not enumerable or are named by a symbol are not written", () => {
    const value: Record<string | symbol, unknown> = { a: 1, [Symbol("hidden")]: 2 };
    Object.defineProperty(value, "quiet", { value: 3, enumerable: false });
    expect(canonicalize(value)).toBe('{"a":1}');
  });

  it("a value that contains itself is refused", () => {
    const object: Record<string, unknown> = { a: 1 };
    object["self"] = object;
    expect(problemOf(object)).toBe("cycle");

    const array: unknown[] = [];
    array.push([{ back: array }]);
    expect(problemOf(array)).toBe("cycle");
  });

  it("a value that appears twice without containing itself is written twice", () => {
    const shared = { b: 1, a: [2] };
    expect(canonicalize({ x: shared, y: shared, z: [shared, shared] })).toBe(
      '{"x":{"a":[2],"b":1},"y":{"a":[2],"b":1},"z":[{"a":[2],"b":1},{"a":[2],"b":1}]}',
    );
  });

  it("the error says nothing about the value", () => {
    const secret = "hunter2-secret";
    for (const value of [{ [secret]: undefined }, [secret, Number.NaN], { [secret]: secret }]) {
      let caught: unknown;
      try {
        canonicalize(value, { maxLength: 4 });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(CanonicalizationError);
      const error = caught as CanonicalizationError;
      expect(error.name).toBe("CanonicalizationError");
      expect(`${error.message} ${String(error.stack)}`).not.toContain(secret);
    }
    expect(new CanonicalizationError("not_json").message).toBe("the value is not JSON data");
    expect(new CanonicalizationError("cycle").message).toBe("the value contains itself");
    expect(new CanonicalizationError("too_long").message).toBe(
      "the canonical form is longer than the limit",
    );
  });
});

describe("canonicalize: limits", () => {
  it("nesting costs no stack", () => {
    const depth = 200_000;
    let arrays: unknown = [];
    let objects: unknown = {};
    for (let level = 1; level < depth; level += 1) {
      arrays = [arrays];
      objects = { a: objects };
    }
    expect(canonicalize(arrays)).toBe("[".repeat(depth) + "]".repeat(depth));
    expect(canonicalize(objects)).toBe('{"a":'.repeat(depth - 1) + "{}" + "}".repeat(depth - 1));
  });

  it("a text of exactly the limit is produced and one unit more is refused", () => {
    const value = { b: ["é", 10], a: "x\n" };
    const text = '{"a":"x\\n","b":["é",10]}';
    expect(canonicalize(value, { maxLength: text.length })).toBe(text);
    expect(problemOf(value, text.length - 1)).toBe("too_long");
    for (let limit = 0; limit < text.length; limit += 1) {
      expect(problemOf(value, limit)).toBe("too_long");
    }
  });

  it("the limit counts every kind of piece", () => {
    expect(canonicalize("abc", { maxLength: 5 })).toBe('"abc"');
    expect(problemOf("abc", 4)).toBe("too_long");
    expect(problemOf("abc", 2)).toBe("too_long");
    // An escape makes the text longer than the string.
    expect(canonicalize("\u0000", { maxLength: 8 })).toBe('"\\u0000"');
    expect(problemOf("\u0000", 7)).toBe("too_long");
    expect(canonicalize({ key: 1 }, { maxLength: 9 })).toBe('{"key":1}');
    expect(problemOf({ key: 1 }, 8)).toBe("too_long");
    expect(problemOf({ key: 1 }, 3)).toBe("too_long");
    expect(problemOf({ key: 1 }, 6)).toBe("too_long");
    expect(canonicalize([null, true, false], { maxLength: 17 })).toBe("[null,true,false]");
    expect(problemOf([null, true, false], 16)).toBe("too_long");
    expect(problemOf(null, 3)).toBe("too_long");
    expect(problemOf(true, 3)).toBe("too_long");
    expect(problemOf(12345, 4)).toBe("too_long");
    expect(problemOf([], 1)).toBe("too_long");
    expect(problemOf([], 0)).toBe("too_long");
    expect(problemOf({}, 1)).toBe("too_long");
    expect(problemOf({}, 0)).toBe("too_long");
    expect(problemOf([1, 2], 2)).toBe("too_long");
  });

  it("the default limit is the documented one and cannot be raised", () => {
    expect(MAX_CANONICAL_LENGTH).toBe(32 * 1024 * 1024);
    const long = "a".repeat(MAX_CANONICAL_LENGTH - 2);
    expect(canonicalize(long)).toHaveLength(MAX_CANONICAL_LENGTH);
    expect(problemOf(`${long}a`)).toBe("too_long");
    expect(problemOf(`${long}a`, MAX_CANONICAL_LENGTH * 2)).toBe("too_long");
    expect(problemOf([long, long], Number.MAX_SAFE_INTEGER)).toBe("too_long");
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1])(
    "a limit of %s is a programming error",
    (maxLength) => {
      expect(() => canonicalize(1, { maxLength })).toThrow(
        new RangeError("maxLength must be a non-negative integer"),
      );
    },
  );

  it("the value is not modified", () => {
    const value = Object.freeze({ b: Object.freeze([Object.freeze({ d: 1, c: 2 })]), a: null });
    const before = JSON.stringify(value);
    expect(canonicalize(value)).toBe('{"a":null,"b":[{"c":2,"d":1}]}');
    expect(JSON.stringify(value)).toBe(before);
    expect(Object.keys(value)).toEqual(["b", "a"]);
  });
});
