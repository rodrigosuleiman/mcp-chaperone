import { isAlias, isMap, isScalar, isSeq, LineCounter, parseDocument } from "yaml";
import type { Document } from "yaml";

import type { ConfigIssue } from "./errors.js";

/** Plain data read from a YAML file: what JSON can express, nothing else. */
export type YamlValue =
  string | number | boolean | null | YamlValue[] | { [key: string]: YamlValue };

/** Most values a file may expand to, aliases included. Bounds what an alias chain can blow up to. */
export const MAX_YAML_VALUES = 10_000;
/** Deepest nesting of collections a file may have. */
export const MAX_YAML_DEPTH = 32;

export interface YamlPosition {
  /** 1-based. */
  readonly line: number;
  /** 1-based. */
  readonly column: number;
}

export interface ParsedYaml {
  readonly value: YamlValue;
  /**
   * Position of the key (in a mapping) or item (in a sequence) at `path`. When
   * the path does not exist all the way, the position of the deepest part
   * that does, so that a missing key points at the mapping it is missing from.
   */
  locate(path: readonly PropertyKey[]): YamlPosition;
}

export type YamlOutcome =
  | { readonly ok: true; readonly document: ParsedYaml }
  | { readonly ok: false; readonly issues: readonly ConfigIssue[] };

const START: YamlPosition = { line: 1, column: 1 };

/** The nodes of a parsed document. */
type YamlNode = NonNullable<Document.Parsed["contents"]>;

/** Where a node of the parsed document starts in the text. */
function offsetOf(node: unknown): number {
  return (node as { range: readonly [number, number, number] }).range[0];
}

/** Turns the nodes of a parsed document into plain data, or finds out why it cannot. */
class Converter {
  /** The first reason the document cannot be used, with where it is. */
  problem: { readonly message: string; readonly offset: number } | undefined;

  readonly #document: Document.Parsed;
  /** Collections being converted right now: an alias to one of them is a cycle. */
  readonly #open = new Set<unknown>();
  #values = 0;

  constructor(document: Document.Parsed) {
    this.#document = document;
  }

  /** Records the first problem. What is returned after that is never used. */
  #reject(message: string, node: unknown): null {
    this.problem ??= { message, offset: offsetOf(node) };
    return null;
  }

  convert(node: YamlNode | null, depth: number): YamlValue {
    if (node === null || this.problem !== undefined) {
      return null;
    }
    this.#values += 1;
    if (this.#values > MAX_YAML_VALUES) {
      return this.#reject(`the file expands to more than ${String(MAX_YAML_VALUES)} values`, node);
    }
    if (depth > MAX_YAML_DEPTH) {
      return this.#reject(
        `collections are nested more than ${String(MAX_YAML_DEPTH)} levels deep`,
        node,
      );
    }
    if (isAlias(node)) {
      const target = node.resolve(this.#document);
      if (target === undefined) {
        return this.#reject("alias refers to an anchor that does not exist", node);
      }
      if (this.#open.has(target)) {
        return this.#reject("alias refers to a collection that contains it", node);
      }
      return this.convert(target as YamlNode, depth);
    }
    if (node.tag !== undefined) {
      return this.#reject("YAML tags are not supported", node);
    }
    if (isScalar(node)) {
      const value: unknown = node.value;
      if (
        value === null ||
        typeof value === "string" ||
        typeof value === "boolean" ||
        (typeof value === "number" && Number.isFinite(value))
      ) {
        return value;
      }
      return this.#reject("only strings, finite numbers, booleans and null are supported", node);
    }
    this.#open.add(node);
    const result = isSeq(node)
      ? node.items.map((item) => this.convert(item, depth + 1))
      : this.#mapping(node, depth);
    this.#open.delete(node);
    return result;
  }

  #mapping(node: Extract<YamlNode, { items: { key: unknown }[] }>, depth: number): YamlValue {
    const result: Record<string, YamlValue> = {};
    for (const pair of node.items) {
      const key: unknown = pair.key;
      if (isScalar(key) && key.tag !== undefined) {
        return this.#reject("YAML tags are not supported", key);
      }
      if (!isScalar(key) || typeof key.value !== "string") {
        return this.#reject("mapping keys must be plain strings", key);
      }
      // Defined, not assigned: a key named `__proto__` must stay ordinary data.
      Object.defineProperty(result, key.value, {
        value: this.convert(pair.value, depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return result;
  }
}

/**
 * Parses one YAML document into plain data.
 *
 * The file is treated as data and nothing more: explicit tags are rejected
 * (custom ones included), mapping keys must be plain strings and unique,
 * aliases are expanded but may not be recursive, and the expanded result is
 * bounded in size and depth. Any parser error or warning rejects the file.
 */
export function parseYaml(text: string): YamlOutcome {
  const lineCounter = new LineCounter();
  const document = parseDocument(text, {
    lineCounter,
    prettyErrors: false,
    schema: "core",
    version: "1.2",
    uniqueKeys: true,
  });
  const position = (offset: number): YamlPosition => {
    const { line, col } = lineCounter.linePos(offset);
    return { line, column: col };
  };
  const problems = [...document.errors, ...document.warnings];
  if (problems.length > 0) {
    return {
      ok: false,
      issues: problems.map((problem) => ({
        message: `invalid YAML: ${problem.message}`,
        ...position(problem.pos[0]),
      })),
    };
  }
  const converter = new Converter(document);
  const value = converter.convert(document.contents, 0);
  if (converter.problem !== undefined) {
    const { message, offset } = converter.problem;
    return { ok: false, issues: [{ message, ...position(offset) }] };
  }
  return {
    ok: true,
    document: {
      value,
      locate: (path) => {
        const offset = locate(document, path);
        return offset === undefined ? START : position(offset);
      },
    },
  };
}

/** Offset of the deepest key or item along `path` that exists in the document. */
function locate(document: Document, path: readonly PropertyKey[]): number | undefined {
  let node: unknown = document.contents;
  let offset: number | undefined;
  for (const segment of path) {
    if (isAlias(node)) {
      node = node.resolve(document);
    }
    if (isMap(node)) {
      const pair = node.items.find((item) => isScalar(item.key) && item.key.value === segment);
      if (pair === undefined) {
        break;
      }
      offset = offsetOf(pair.key);
      node = pair.value;
    } else if (isSeq(node) && typeof segment === "number") {
      const item: unknown = node.items[segment];
      if (item === undefined || item === null) {
        break;
      }
      offset = offsetOf(item);
      node = item;
    } else {
      break;
    }
  }
  return offset;
}
