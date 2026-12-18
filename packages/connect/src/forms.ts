/*
 * Copyright 2026 Bad Monkey, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * The canonical forms of a schema card a TypeScript peer holds (SPEC §6.1a; srad/a2ui-remix.md §6.3.6 L2,
 * L3 and §6.8 L10), the twins of agentspaces-connect-core's `SchemaForms` and `Edn` and
 * agentspaces-connect-schemas' `AvroForm`, `IcebergForm` and `CsvwForm`:
 *
 * - JSON Schema 2020-12 (`application/schema+json`): canonical JSON (RFC 8785);
 * - Malli (`application/edn;profile=malli`): canonical EDN, and the JSON Schema a Malli schema maps to;
 * - Avro (`application/vnd.apache.avro+json`): the Parsing Canonical Form with each `logicalType`, and a
 *   decimal's `precision` and `scale`, kept (L10), and the JSON Schema of the record;
 * - Iceberg (`application/vnd.apache.iceberg.schema+json`) and CSVW (`application/csvm+json`): canonical
 *   JSON of the document, and its JSON Schema.
 *
 * Each gives the same bytes and the same JSON Schema as Java for the same document. Parquet and Turtle stay
 * Java's: a card in either form is `unresolved` on a TypeScript peer, as on a Java peer whose classpath lacks
 * the form. EDN reads integers as `bigint`, doubles as `number` and `M` decimals as `EdnDecimal`, as Java
 * tells `Long` from `Double`; a JSON number written with a fraction or an exponent is remembered as a double
 * (`parseJson`, `isDouble`), so a whole double bound renders as Java renders it (`1.0`). Portable: no Node
 * module is imported.
 */

import { bytes, cryptoPort } from "@agentspaces/client";
import type { wire } from "@agentspaces/client";
import { canonicalJson } from "./datacards.js";

type Dict = wire.Dict;

export const CANONICAL = "application/schema+json";
export const MALLI = "application/edn;profile=malli";
export const AVRO = "application/vnd.apache.avro+json";
export const ICEBERG = "application/vnd.apache.iceberg.schema+json";
export const CSVW = "application/csvm+json";

// ------------------------------------------------------------------ doubles in JSON

const DOUBLES = new WeakMap<object, Set<string>>();

/** Marks the number at `holder[key]` as a double, written with a fraction or an exponent (Java's `Double`). */
export function markDouble(holder: object, key: string | number): void {
  const keys = DOUBLES.get(holder) ?? new Set<string>();
  keys.add(String(key));
  DOUBLES.set(holder, keys);
}

/** Whether the number at `holder[key]` is a double: its JSON text had a fraction or an exponent, or it was marked. */
export function isDouble(holder: object, key: string | number): boolean {
  return DOUBLES.get(holder)?.has(String(key)) ?? false;
}

/**
 * JSON text read as `JSON.parse` reads it, remembering which numbers were written as doubles (`1.0`, `2e0`)
 * so a reader can tell them from integers as Java's JSON reader does. Needs the reviver's source text
 * (Node 22 and later); without it, every number reads as before.
 */
export function parseJson(text: string): unknown {
  return JSON.parse(text, function (this: unknown, key: string, value: unknown, context?: { source?: string }) {
    if (typeof value === "number" && this !== null && typeof this === "object" && /[.eE]/.test(context?.source ?? "")) {
      markDouble(this as object, key);
    }
    return value;
  } as (key: string, value: unknown) => unknown);
}

function jsonObject(text: string): Dict {
  let value: unknown;
  try {
    value = parseJson(text);
  } catch (e) {
    throw new Error(`not JSON: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("a schema is a JSON object");
  }
  return value as Dict;
}

// ------------------------------------------------------------------ EDN values

/** An EDN keyword, written `:name`. */
export class Keyword {
  constructor(readonly name: string) {}
}

/**
 * The reader's bounds (SPEC §6.1a, Java's `Edn.MAX_DEPTH` and `Edn.MAX_BYTES`; srad/a2ui-remix.md §10.37): a
 * document past 1 MiB of UTF-8, or nested deeper than 64 levels (each list, vector, map, set, tagged element and
 * `#_` discard is a level), is refused with an `Error`, never a stack overflow.
 */
export const MAX_DEPTH = 64;
export const MAX_BYTES = 1 << 20;

/** The UTF-8 length of a text, counted no further than one past `MAX_BYTES` (a lone surrogate is 3, as in Java). */
function utf8Length(text: string): number {
  if (text.length > MAX_BYTES) {
    return text.length;
  }
  let n = 0;
  for (let i = 0; i < text.length && n <= MAX_BYTES; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) {
      n += 1;
    } else if (c < 0x800) {
      n += 2;
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length && text.charCodeAt(i + 1) >= 0xdc00 && text.charCodeAt(i + 1) <= 0xdfff) {
      n += 4;
      i++;
    } else {
      n += 3;
    }
  }
  return n;
}

/** Throws for a value nested deeper than `MAX_DEPTH` (`Edn.within`), walked without recursion. */
function within(value: unknown, what: string): void {
  const stack: [unknown, number][] = [[value, 0]];
  while (stack.length > 0) {
    const [v, d] = stack.pop()!;
    let children: unknown[];
    if (v instanceof EdnMap) {
      children = v.entries.flat();
    } else if (Array.isArray(v)) {
      children = v;
    } else if (v instanceof EdnList || v instanceof EdnSet) {
      children = v.elements;
    } else if (v instanceof EdnTagged) {
      children = [v.value];
    } else if (v !== null && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
      children = Object.values(v as Dict);
    } else {
      continue;
    }
    if (d + 1 > MAX_DEPTH) {
      throw new Error(`${what}: nested deeper than ${MAX_DEPTH} levels`);
    }
    for (const c of children) {
      stack.push([c, d + 1]);
    }
  }
}

/** An EDN symbol, written as its name. */
export class EdnSymbol {
  constructor(readonly name: string) {}
}

/** An EDN character, written `\c`. */
export class EdnChar {
  constructor(readonly value: string) {}
}

/** An exact EDN decimal, written with `M`: its text as read. */
export class EdnDecimal {
  constructor(readonly text: string) {}
}

/** A double that Java writes with its fraction (`1.0`), however whole. */
export class EdnDouble {
  constructor(readonly value: number) {}
}

/** An EDN list, written `(a b c)`; a vector is an array. */
export class EdnList {
  constructor(readonly elements: unknown[]) {}
}

/** An EDN tagged element, written `#tag value`. */
export class EdnTagged {
  constructor(readonly tag: string, readonly value: unknown) {}
}

/** An EDN set, its elements in reading order. */
export class EdnSet {
  constructor(readonly elements: unknown[]) {}
}

/** An EDN map, its entries in reading order; keys are compared by their canonical text. */
export class EdnMap {
  constructor(readonly entries: [unknown, unknown][]) {}

  get(key: unknown): unknown {
    const wanted = canonicalEdn(key);
    return this.entries.find(([k]) => canonicalEdn(k) === wanted)?.[1];
  }

  keys(): unknown[] {
    return this.entries.map(([k]) => k);
  }
}

const KEYWORD = /^[A-Za-z*+!_'?<>=\-][A-Za-z0-9*+!_'?<>=.\-]*(\/[A-Za-z0-9*+!_'?<>=.\-]+)?$/;
const INTEGER = /^[+-]?(0|[1-9][0-9]*)N?$/;
const FLOAT = /^[+-]?(0|[1-9][0-9]*)(\.[0-9]*)?([eE][+-]?[0-9]+)?M?$/;

/** `Character.isWhitespace`, one UTF-16 code unit at a time, as Java reads text. */
function javaWhitespace(c: string): boolean {
  if ("\t\n\u000b\f\r\u001c\u001d\u001e\u001f".includes(c)) {
    return true;
  }
  if (c === " " || c === " " || c === " ") {
    return false;
  }
  return /^[\p{Zs}\p{Zl}\p{Zp}]$/u.test(c);
}

function javaLetter(c: string): boolean {
  return /^\p{L}$/u.test(c);
}

function javaDigit(c: string): boolean {
  return /^\p{Nd}$/u.test(c);
}

function symbolChar(c: string): boolean {
  return javaLetter(c) || javaDigit(c) || ".*+!-_?$%&=<>#:'".includes(c);
}

function symbolPart(part: string): boolean {
  const first = part[0]!;
  if (javaDigit(first) || first === ":" || first === "#") {
    return false;
  }
  if ((first === "-" || first === "+" || first === ".") && part.length > 1 && javaDigit(part[1]!)) {
    return false;
  }
  for (let i = 0; i < part.length; i++) {
    if (!symbolChar(part[i]!)) {
      return false;
    }
  }
  return true;
}

/** Whether a text reads back as one symbol (`Edn.symbolText`). */
function symbolText(name: string): boolean {
  if (!name) {
    return false;
  }
  if (name === "/") {
    return true;
  }
  if (name === "nil" || name === "true" || name === "false") {
    return false;
  }
  const slash = name.indexOf("/");
  if (slash >= 0) {
    return slash > 0 && slash < name.length - 1 && name.indexOf("/", slash + 1) < 0
      && symbolPart(name.slice(0, slash)) && symbolPart(name.slice(slash + 1));
  }
  return symbolPart(name);
}

// ------------------------------------------------------------------ canonical EDN

const ENCODER = new TextEncoder();

function utf8Order(a: string, b: string): number {
  const x = ENCODER.encode(a);
  const y = ENCODER.encode(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i]) {
      return x[i]! - y[i]!;
    }
  }
  return x.length - y.length;
}

/** An exact decimal's plain digits, trailing fraction zeros removed (`BigDecimal.stripTrailingZeros().toPlainString()`). */
function plainDecimal(text: string): string {
  const m = /^([+-]?)(\d+)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (m === null) {
    throw new Error(`EDN: the decimal ${text}`);
  }
  const fraction = m[3] ?? "";
  let digits = (m[2]! + fraction).replace(/^0+/, "");
  const point = m[2]!.length + Number(m[4] ?? 0) - ((m[2]! + fraction).length - digits.length);
  if (digits === "") {
    return "0";
  }
  digits = digits.replace(/0+$/, "");
  let plain: string;
  if (point <= 0) {
    plain = `0.${"0".repeat(-point)}${digits}`;
  } else if (point >= digits.length) {
    plain = digits + "0".repeat(point - digits.length);
  } else {
    plain = `${digits.slice(0, point)}.${digits.slice(point)}`;
  }
  return (m[1] === "-" ? "-" : "") + plain;
}

/** A double as ECMAScript prints it (RFC 8785 §3.2.2.3), `-0` as `0`. */
function esNumber(d: number): string {
  return Object.is(d, -0) ? "0" : String(d);
}

/**
 * The canonical EDN text of a value (`Edn.canonical`, SPEC §6.1a): single spaces, no commas, map entries and
 * set elements sorted by their canonical texts as UTF-8 bytes (duplicates refused), integers plain, doubles as
 * ECMAScript prints them with `.0` added when needed, `M` decimals without trailing zeros, strings and
 * characters with fixed escapes. Throws for what EDN cannot carry.
 */
export function canonicalEdn(value: unknown): string {
  within(value, "EDN");
  const out: string[] = [];
  write(value, out);
  return out.join("");
}

/** The canonical bytes of an EDN document: its one value's canonical text in UTF-8. */
export function canonicalEdnText(document: string): string {
  return canonicalEdn(readEdn(document));
}

function write(v: unknown, out: string[]): void {
  if (v === null || v === undefined) {
    out.push("nil");
  } else if (typeof v === "boolean") {
    out.push(v ? "true" : "false");
  } else if (v instanceof Keyword) {
    if (!KEYWORD.test(v.name) && !symbolText(v.name)) {
      throw new Error(`EDN: :${v.name} is not a keyword`);
    }
    out.push(`:${v.name}`);
  } else if (v instanceof EdnSymbol) {
    if (!symbolText(v.name)) {
      throw new Error(`EDN: ${v.name} is not a symbol`);
    }
    out.push(v.name);
  } else if (typeof v === "string") {
    string(v, out);
  } else if (v instanceof EdnChar) {
    character(v.value, out);
  } else if (typeof v === "bigint") {
    out.push(String(v));
  } else if (v instanceof EdnDecimal) {
    out.push(`${plainDecimal(v.text)}M`);
  } else if (typeof v === "number" || v instanceof EdnDouble) {
    const d = typeof v === "number" ? v : v.value;
    if (!Number.isFinite(d)) {
      throw new Error("EDN: the canonical form holds no NaN or infinity");
    }
    const text = esNumber(d);
    out.push(text.includes(".") || text.includes("e") ? text : `${text}.0`);
  } else if (v instanceof EdnMap) {
    const entries = new Map<string, string>();
    for (const [k, x] of v.entries) {
      const key = canonicalEdn(k);
      if (entries.has(key)) {
        throw new Error(`EDN: the map holds the key ${key} twice`);
      }
      entries.set(key, canonicalEdn(x));
    }
    out.push(`{${[...entries.keys()].sort(utf8Order).map((k) => `${k} ${entries.get(k)!}`).join(" ")}}`);
  } else if (v instanceof EdnSet) {
    const elements = v.elements.map(canonicalEdn).sort(utf8Order);
    for (let i = 1; i < elements.length; i++) {
      if (elements[i] === elements[i - 1]) {
        throw new Error(`EDN: the set holds ${elements[i]!} twice`);
      }
    }
    out.push(`#{${elements.join(" ")}}`);
  } else if (v instanceof EdnList) {
    out.push(`(${v.elements.map(canonicalEdn).join(" ")})`);
  } else if (v instanceof EdnTagged) {
    if (!symbolText(v.tag) || !javaLetter(v.tag[0]!)) {
      throw new Error(`EDN: #${v.tag} is not a tag`);
    }
    out.push(`#${v.tag} `);
    write(v.value, out);
  } else if (Array.isArray(v)) {
    out.push(`[${v.map(canonicalEdn).join(" ")}]`);
  } else {
    throw new Error(`EDN: no form for ${typeof v}`);
  }
}

function hex4(code: number): string {
  return `\\u${code.toString(16).padStart(4, "0")}`;
}

function string(s: string, out: string[]): void {
  out.push('"');
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    const code = s.charCodeAt(i);
    if (c === '"') {
      out.push('\\"');
    } else if (c === "\\") {
      out.push("\\\\");
    } else if (c === "\n") {
      out.push("\\n");
    } else if (c === "\r") {
      out.push("\\r");
    } else if (c === "\t") {
      out.push("\\t");
    } else if (code < 0x20 || code === 0x7f) {
      out.push(hex4(code));
    } else {
      out.push(c);
    }
  }
  out.push('"');
}

const CHAR_NAMES: Record<string, string> = { "\n": "newline", "\r": "return", " ": "space", "\t": "tab",
  "\f": "formfeed", "\b": "backspace" };

function character(c: string, out: string[]): void {
  const code = c.charCodeAt(0);
  if (CHAR_NAMES[c] !== undefined) {
    out.push(`\\${CHAR_NAMES[c]}`);
  } else if (code < 0x20 || code === 0x7f || javaWhitespace(c) || (code >= 0xd800 && code <= 0xdfff)) {
    out.push(hex4(code));
  } else {
    out.push(`\\${c}`);
  }
}

// ------------------------------------------------------------------ reading EDN

/**
 * Reads one EDN value (`Edn.read`): `nil` as null, booleans, integers as `bigint`, doubles as `number`, `M`
 * decimals as `EdnDecimal`, strings, characters as `EdnChar`, keywords, symbols, vectors as arrays, lists as
 * `EdnList`, maps as `EdnMap`, sets as `EdnSet` and tagged elements as `EdnTagged`. Comments, commas and `#_`
 * discards are dropped; ratios, `##Inf`, metadata, reader conditionals, `::` keywords and duplicate keys are
 * refused, as is a document past `MAX_BYTES` or `MAX_DEPTH`.
 */
export function readEdn(text: string): unknown {
  if (utf8Length(text) > MAX_BYTES) {
    throw new Error(`EDN: the document is longer than ${MAX_BYTES} bytes`);
  }
  const r = new EdnReader(text);
  r.skip();
  if (r.done()) {
    throw new Error("EDN: the document holds no value");
  }
  const value = r.value();
  r.skip();
  if (!r.done()) {
    throw new Error(`EDN: more than one value (at offset ${r.pos})`);
  }
  return value;
}

function delimiter(c: string): boolean {
  return javaWhitespace(c) || c === "," || '()[]{}";'.includes(c);
}

class EdnReader {
  pos = 0;
  /** The levels open at `pos`: collections, tagged elements and discards. */
  private depth = 0;

  constructor(private readonly s: string) {}

  private enter(): void {
    if (++this.depth > MAX_DEPTH) {
      throw this.error(`nesting deeper than ${MAX_DEPTH} levels`);
    }
  }

  done(): boolean {
    return this.pos >= this.s.length;
  }

  error(what: string): Error {
    return new Error(`EDN: ${what} at offset ${this.pos}`);
  }

  skip(): void {
    const s = this.s;
    while (this.pos < s.length) {
      const c = s[this.pos]!;
      if (javaWhitespace(c) || c === ",") {
        this.pos++;
      } else if (c === ";") {
        while (this.pos < s.length && s[this.pos] !== "\n") {
          this.pos++;
        }
      } else if (c === "#" && this.pos + 1 < s.length && s[this.pos + 1] === "_") {
        this.enter();   // a discard nests: #_#_#_... recurses as deep as a vector would
        try {
          this.pos += 2;
          this.skip();
          if (this.done()) {
            throw this.error("a discard with nothing after it");
          }
          this.value();
        } finally {
          this.depth--;
        }
      } else {
        return;
      }
    }
  }

  value(): unknown {
    const c = this.s[this.pos]!;
    if (!"[({#".includes(c)) {
      return this.form(c);
    }
    this.enter();
    try {
      return this.form(c);
    } finally {
      this.depth--;
    }
  }

  private form(c: string): unknown {
    switch (c) {
      case '"': return this.string();
      case "[": this.pos++; return this.elements("]");
      case "(": this.pos++; return new EdnList(this.elements(")"));
      case "{": this.pos++; return this.map();
      case "\\": return this.character();
      case ":": return this.keyword();
      case "#": return this.dispatch();
      case ")": case "]": case "}": throw this.error(`an unmatched ${c}`);
      case "^": case "@": case "`": case "~": case "'":
        throw this.error(`the Clojure reader form ${c}, which EDN does not have`);
      default: return this.token();
    }
  }

  private elements(close: string): unknown[] {
    const out: unknown[] = [];
    for (;;) {
      this.skip();
      if (this.done()) {
        throw this.error(`a collection that never closes with ${close}`);
      }
      if (this.s[this.pos] === close) {
        this.pos++;
        return out;
      }
      out.push(this.value());
    }
  }

  private map(): EdnMap {
    const at = this.pos;
    const all = this.elements("}");
    if (all.length % 2 !== 0) {
      this.pos = at;
      throw this.error("a map with an odd number of forms");
    }
    const seen = new Set<string>();
    const entries: [unknown, unknown][] = [];
    for (let i = 0; i < all.length; i += 2) {
      const key = canonicalEdn(all[i]);
      if (seen.has(key)) {
        this.pos = at;
        throw this.error(`a map that holds the key ${key} twice`);
      }
      seen.add(key);
      entries.push([all[i], all[i + 1]]);
    }
    return new EdnMap(entries);
  }

  private dispatch(): unknown {
    if (this.pos + 1 >= this.s.length) {
      throw this.error("a lone #");
    }
    const next = this.s[this.pos + 1]!;
    if (next === "{") {
      const at = this.pos;
      this.pos += 2;
      const all = this.elements("}");
      const seen = new Set<string>();
      for (const e of all) {
        const key = canonicalEdn(e);
        if (seen.has(key)) {
          this.pos = at;
          throw this.error(`a set that holds ${key} twice`);
        }
        seen.add(key);
      }
      return new EdnSet(all);
    }
    if (javaLetter(next)) {
      this.pos++;
      const tag = this.token();
      if (!(tag instanceof EdnSymbol)) {
        throw this.error("a tag that is not a symbol");
      }
      this.skip();
      if (this.done()) {
        throw this.error("a tag with no value");
      }
      return new EdnTagged(tag.name, this.value());
    }
    throw this.error(`the dispatch #${next}, which EDN does not have`);
  }

  private string(): string {
    const s = this.s;
    this.pos++;
    let out = "";
    while (this.pos < s.length) {
      const c = s[this.pos++]!;
      if (c === '"') {
        return out;
      }
      if (c !== "\\") {
        out += c;
        continue;
      }
      if (this.pos >= s.length) {
        break;
      }
      const e = s[this.pos++]!;
      const simple: Record<string, string> = { '"': '"', "\\": "\\", n: "\n", r: "\r", t: "\t", b: "\b", f: "\f" };
      if (simple[e] !== undefined) {
        out += simple[e];
      } else if (e === "u") {
        if (this.pos + 4 > s.length) {
          throw this.error("a short \\u escape");
        }
        const digits = s.slice(this.pos, this.pos + 4);
        if (!/^[0-9A-Fa-f]{4}$/.test(digits)) {
          throw this.error("a malformed \\u escape");
        }
        out += String.fromCharCode(parseInt(digits, 16));
        this.pos += 4;
      } else {
        throw this.error(`the string escape \\${e}`);
      }
    }
    throw this.error("a string that never closes");
  }

  private delimited(): string {
    const start = this.pos;
    while (this.pos < this.s.length && !delimiter(this.s[this.pos]!)) {
      this.pos++;
    }
    return this.s.slice(start, this.pos);
  }

  private character(): EdnChar {
    this.pos++;
    if (this.done()) {
      throw this.error("a lone \\");
    }
    const start = this.pos;
    this.pos++;
    while (this.pos < this.s.length && !delimiter(this.s[this.pos]!)) {
      this.pos++;
    }
    const name = this.s.slice(start, this.pos);
    if (name.length === 1) {
      return new EdnChar(name);
    }
    const named: Record<string, string> = { newline: "\n", return: "\r", space: " ", tab: "\t", formfeed: "\f",
      backspace: "\b" };
    if (named[name] !== undefined) {
      return new EdnChar(named[name]);
    }
    if (name.length === 5 && name[0] === "u" && /^[0-9A-Fa-f]{4}$/.test(name.slice(1))) {
      return new EdnChar(String.fromCharCode(parseInt(name.slice(1), 16)));
    }
    throw this.error(`the character \\${name}`);
  }

  private keyword(): Keyword {
    this.pos++;
    if (!this.done() && this.s[this.pos] === ":") {
      throw this.error("an auto-resolved keyword (::), which EDN does not have");
    }
    const start = this.pos;
    const name = this.delimited();
    if (!name || name === "/" || !symbolText(name)) {
      this.pos = start;
      throw this.error(`the keyword :${name}`);
    }
    return new Keyword(name);
  }

  private token(): unknown {
    const start = this.pos;
    const t = this.delimited();
    if (!t) {
      throw this.error(`an unexpected ${this.s[this.pos]!}`);
    }
    if (t === "nil") {
      return null;
    }
    if (t === "true") {
      return true;
    }
    if (t === "false") {
      return false;
    }
    const first = t[0]!;
    if (javaDigit(first) || ((first === "-" || first === "+") && t.length > 1 && javaDigit(t[1]!))) {
      return this.number(t, start);
    }
    if (!symbolText(t)) {
      this.pos = start;
      throw this.error(`the symbol ${t}`);
    }
    return new EdnSymbol(t);
  }

  private number(t: string, start: number): unknown {
    if (INTEGER.test(t)) {
      return BigInt(t.endsWith("N") ? t.slice(0, -1) : t);
    }
    if (FLOAT.test(t)) {
      if (t.endsWith("M")) {
        return new EdnDecimal(t.slice(0, -1));
      }
      const d = Number(t);
      if (!Number.isFinite(d)) {
        this.pos = start;
        throw this.error(`the number ${t}, beyond a double`);
      }
      return d;
    }
    this.pos = start;
    throw this.error(`the number ${t} (ratios, radixes and octal are Clojure's, not EDN's)`);
  }
}

// ------------------------------------------------------------------ Malli to JSON Schema

/**
 * The JSON Schema a Malli schema maps to without loss (`SchemaRenderings.jsonSchemaOfMalli`): `[:map ...]`
 * with `{:closed true}` and `{:optional true}` keys, the scalars and their predicates, `:min`/`:max`,
 * `:json-schema/format`, `[:re ...]`, `[:and <string> [:re ...]]`, `[:enum ...]`, `[:= v]`, `[:vector ...]`
 * and `[:maybe ...]`. Throws, naming the path, for anything else, or for a schema nested deeper than `MAX_DEPTH`.
 */
export function jsonSchemaOfMalli(malli: unknown): Dict {
  within(malli, "Malli");
  return fromMalli(malli, "#");
}

function nameOf(v: unknown): string {
  return v instanceof Keyword || v instanceof EdnSymbol ? v.name : "";
}

function scalar(name: string, path: string, out: Dict): Dict {
  const types: Record<string, string> = { string: "string", int: "integer", double: "number", boolean: "boolean",
    nil: "null" };
  if (types[name] !== undefined) {
    out["type"] = types[name]!;
  } else if (name !== "any") {
    throw new Error(`Malli: ${path} uses :${name}, which maps to no JSON Schema`);
  }
  return out;
}

/** A number of EDN as JSON holds it, a double marked so it renders as Java renders it. */
function putNumber(holder: Dict | unknown[], key: string | number, v: unknown): void {
  let n: number;
  if (typeof v === "bigint") {
    n = Number(v);
  } else if (v instanceof EdnDecimal) {
    n = Number(v.text);
    markDouble(holder, key);
  } else {
    n = v as number;
    markDouble(holder, key);
  }
  (holder as Record<string | number, unknown>)[key] = n;
}

function isEdnNumber(v: unknown): boolean {
  return typeof v === "bigint" || typeof v === "number" || v instanceof EdnDecimal;
}

function malliBounds(props: EdnMap, low: string, high: string, path: string, out: Dict): void {
  for (const [k, v] of props.entries) {
    const name = k instanceof Keyword ? k.name : "";
    if (name === "min" || name === "max") {
      if (!isEdnNumber(v)) {
        throw new Error(`Malli: ${path} has a :${name} that is not a number`);
      }
      putNumber(out, name === "min" ? low : high, v);
    }
  }
}

function jsonValues(values: unknown[], path: string): unknown[] {
  const out: unknown[] = [];
  values.forEach((v, i) => {
    if (v === null || typeof v === "string" || typeof v === "boolean") {
      out.push(v);
    } else if (typeof v === "bigint" || typeof v === "number") {
      out.push(0);
      putNumber(out, i, v);
    } else {
      throw new Error(`Malli: ${path} holds the value ${canonicalEdn(v)}, which JSON cannot carry as it is`);
    }
  });
  return out;
}

function fromMalli(m: unknown, path: string): Dict {
  const out: Dict = {};
  if (m instanceof Keyword) {
    return scalar(m.name, path, out);
  }
  if (m instanceof EdnSymbol) {
    const predicates: Record<string, string> = { "string?": "string", "int?": "int", "integer?": "int",
      "number?": "double", "double?": "double", "boolean?": "boolean", "nil?": "nil", "any?": "any" };
    if (predicates[m.name] === undefined) {
      throw new Error(`Malli: ${path} uses the predicate ${m.name}, which maps to no JSON Schema`);
    }
    return scalar(predicates[m.name]!, path, out);
  }
  if (!Array.isArray(m) || m.length === 0) {
    throw new Error(`Malli: ${path} is ${canonicalEdn(m)}, which is no Malli schema this maps`);
  }
  const head = m[0];
  const op = nameOf(head);
  let at = 1;
  let props = new EdnMap([]);
  if (m.length > 1 && m[1] instanceof EdnMap) {
    props = m[1];
    at = 2;
  }
  const children = m.slice(at);
  switch (op) {
    case "map": {
      out["type"] = "object";
      for (const key of props.keys()) {
        if (!(key instanceof Keyword && key.name === "closed")) {
          throw new Error(`Malli: ${path} has the map property ${canonicalEdn(key)}, which maps to no JSON Schema`);
        }
      }
      if (props.get(new Keyword("closed")) === true) {
        out["additionalProperties"] = false;
      }
      const properties: Dict = {};
      const required: string[] = [];
      for (const child of children) {
        if (!Array.isArray(child) || child.length < 2 || child.length > 3) {
          throw new Error(`Malli: ${path} has the map entry ${canonicalEdn(child)}, which is not [key schema]`);
        }
        const key = child[0];
        const name = key instanceof Keyword ? key.name : typeof key === "string" ? key : null;
        if (name === null) {
          throw new Error(`Malli: ${path} has the key ${canonicalEdn(key)}, which is neither a keyword nor a string`);
        }
        let optional = false;
        if (child.length === 3) {
          const entryProps = child[1];
          if (!(entryProps instanceof EdnMap)) {
            throw new Error(`Malli: ${path}/properties/${name} has no property map before its schema`);
          }
          for (const [k, v] of entryProps.entries) {
            if (!(k instanceof Keyword && k.name === "optional")) {
              throw new Error(`Malli: ${path}/properties/${name} has the entry property ${canonicalEdn(k)}, `
                + "which maps to no JSON Schema");
            }
            optional = v === true;
          }
        }
        if (Object.prototype.hasOwnProperty.call(properties, name)) {
          throw new Error(`Malli: ${path} names the key ${name} twice`);
        }
        properties[name] = fromMalli(child[child.length - 1], `${path}/properties/${name}`);
        if (!optional) {
          required.push(name);
        }
      }
      if (required.length > 0) {
        out["required"] = required;
      }
      out["properties"] = properties;
      return out;
    }
    case "vector":
    case "sequential": {
      if (children.length !== 1) {
        throw new Error(`Malli: ${path} is a ${op} of ${children.length} schemas`);
      }
      out["type"] = "array";
      for (const key of props.keys()) {
        const name = key instanceof Keyword ? key.name : "";
        if (name !== "min" && name !== "max") {
          throw new Error(`Malli: ${path} has the property ${canonicalEdn(key)}, which maps to no JSON Schema`);
        }
      }
      malliBounds(props, "minItems", "maxItems", path, out);
      const item = fromMalli(children[0], `${path}/items`);
      if (Object.keys(item).length > 0) {
        out["items"] = item;
      }
      return out;
    }
    case "enum":
      if (props.entries.length > 0) {
        throw new Error(`Malli: ${path} has enum properties, which map to no JSON Schema`);
      }
      out["enum"] = jsonValues(children, path) as Dict[string];
      return out;
    case "=":
      if (children.length !== 1 || props.entries.length > 0) {
        throw new Error(`Malli: ${path} is an [:= ...] of ${children.length} values`);
      }
      {
        const [value] = jsonValues(children, path);
        out["const"] = value as Dict[string];
        if (typeof children[0] === "number") {
          markDouble(out, "const");
        }
      }
      return out;
    case "maybe": {
      if (children.length !== 1 || props.entries.length > 0) {
        throw new Error(`Malli: ${path} is a [:maybe ...] of ${children.length} schemas`);
      }
      const inner = fromMalli(children[0], path);
      if (typeof inner["type"] === "string") {
        inner["type"] = [inner["type"], "null"];
      } else if (Array.isArray(inner["enum"])) {
        (inner["enum"] as unknown[]).push(null);
      } else {
        throw new Error(`Malli: ${path} is a [:maybe ...] of a schema with no single type`);
      }
      return inner;
    }
    case "re":
      if (children.length !== 1 || typeof children[0] !== "string" || props.entries.length > 0) {
        throw new Error(`Malli: ${path} is a [:re ...] without one pattern string`);
      }
      out["type"] = "string";
      out["pattern"] = children[0];
      return out;
    case "and": {
      if (children.length !== 2 || props.entries.length > 0) {
        throw new Error(`Malli: ${path} is an [:and ...] other than a string and its [:re ...]`);
      }
      const base = fromMalli(children[0], path);
      const re = fromMalli(children[1], path);
      if (base["type"] !== "string" || "pattern" in base || typeof re["pattern"] !== "string" || Object.keys(re).length !== 2) {
        throw new Error(`Malli: ${path} is an [:and ...] other than a string and its [:re ...]`);
      }
      base["pattern"] = re["pattern"];
      return base;
    }
    case "string": case "int": case "double": case "boolean": case "nil": case "any": {
      if (children.length > 0) {
        throw new Error(`Malli: ${path} gives :${op} children`);
      }
      scalar(op, path, out);
      for (const key of props.keys()) {
        const name = key instanceof Keyword ? key.name : "";
        if (name !== "min" && name !== "max" && !(op === "string" && name === "json-schema/format")) {
          throw new Error(`Malli: ${path} has the property ${canonicalEdn(key)}, which maps to no JSON Schema`);
        }
      }
      if (op === "string") {
        malliBounds(props, "minLength", "maxLength", path, out);
        const format = props.get(new Keyword("json-schema/format"));
        if (typeof format === "string") {
          out["format"] = format;
        }
      } else if (op === "int" || op === "double") {
        malliBounds(props, "minimum", "maximum", path, out);
      } else if (props.entries.length > 0) {
        throw new Error(`Malli: ${path} gives :${op} properties`);
      }
      return out;
    }
    default: {
      if (head instanceof EdnSymbol && children.length === 0) {
        const s = fromMalli(head, path);
        const kind = String(s["type"]);
        for (const key of props.keys()) {
          const name = key instanceof Keyword ? key.name : "";
          if ((name !== "min" && name !== "max") || (kind !== "number" && kind !== "integer")) {
            throw new Error(`Malli: ${path} has the property ${canonicalEdn(key)} on ${head.name}, `
              + "which maps to no JSON Schema");
          }
        }
        malliBounds(props, "minimum", "maximum", path, s);
        return s;
      }
      throw new Error(`Malli: ${path} uses ${op || canonicalEdn(head)}, which maps to no JSON Schema`);
    }
  }
}

// ------------------------------------------------------------------ Avro

const AVRO_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PRIMITIVES = ["null", "boolean", "int", "long", "float", "double", "bytes", "string"];
const LONG = 2n ** 63n;

type AvroNode = {
  type: string;
  props: Dict;
  name: string;
  fields?: [string, AvroNode][];
  symbols?: string[];
  size?: number;
  items?: AvroNode;
  values?: AvroNode;
  branches?: AvroNode[];
};

class AvroParser {
  private readonly named = new Map<string, AvroNode>();

  private fail(what: string): Error {
    return new Error(`not an Avro schema: ${what}`);
  }

  private full(name: unknown, namespace: string | null, space: string): [string, string] {
    if (typeof name !== "string" || !name) {
      throw this.fail(`a named type has the name ${JSON.stringify(name)}`);
    }
    let full: string;
    let ns: string;
    if (name.includes(".")) {
      full = name;
      ns = name.slice(0, name.lastIndexOf("."));
    } else {
      ns = namespace === null ? space : namespace;
      full = ns ? `${ns}.${name}` : name;
    }
    for (const part of full.split(".")) {
      if (!AVRO_NAME.test(part)) {
        throw this.fail(`the name ${full} is not an Avro name`);
      }
    }
    return [full, ns];
  }

  private define(full: string, node: AvroNode): void {
    if (this.named.has(full) || PRIMITIVES.includes(full)) {
      throw this.fail(`can't redefine ${full}`);
    }
    this.named.set(full, node);
  }

  parse(v: unknown, space: string): AvroNode {
    if (typeof v === "string") {
      if (PRIMITIVES.includes(v)) {
        return { type: v, props: {}, name: "" };
      }
      const full = v.includes(".") ? v : space ? `${space}.${v}` : v;
      const found = this.named.get(full) ?? this.named.get(v);
      if (found === undefined) {
        throw this.fail(`${v} is not a defined name`);
      }
      return found;
    }
    if (Array.isArray(v)) {
      return { type: "union", props: {}, name: "", branches: v.map((b) => this.parse(b, space)) };
    }
    if (v === null || typeof v !== "object") {
      throw this.fail(`${JSON.stringify(v)} is no schema`);
    }
    const o = v as Dict;
    const t = o["type"];
    if (typeof t !== "string") {
      throw this.fail("no type");
    }
    const reserved = new Set(["type", "name", "namespace", "doc", "aliases", "fields", "symbols", "size", "items",
      "values", "default", "order"]);
    const props: Dict = {};
    for (const [k, x] of Object.entries(o)) {
      if (!reserved.has(k)) {
        props[k] = x;
        if (isDouble(o, k)) {
          markDouble(props, k);
        }
      }
    }
    if (PRIMITIVES.includes(t)) {
      return { type: t, props, name: "" };
    }
    if (t === "record" || t === "error" || t === "enum" || t === "fixed") {
      const namespace = o["namespace"];
      if (namespace !== undefined && namespace !== null && typeof namespace !== "string") {
        throw this.fail("a namespace that is not text");
      }
      const [full, ns] = this.full(o["name"], typeof namespace === "string" ? namespace : null, space);
      if (t === "record" || t === "error") {
        const node: AvroNode = { type: "record", props, name: full, fields: [] };
        this.define(full, node);
        const fields = o["fields"];
        if (!Array.isArray(fields)) {
          throw this.fail(`the record ${full} has no fields`);
        }
        const names = new Set<string>();
        for (const f of fields) {
          const field = f as Dict;
          if (field === null || typeof field !== "object" || typeof field["name"] !== "string" || !("type" in field)) {
            throw this.fail(`the record ${full} has a field with no name or type`);
          }
          const name = field["name"];
          if (!AVRO_NAME.test(name) || names.has(name)) {
            throw this.fail(`the record ${full} has the field ${name}`);
          }
          names.add(name);
          node.fields!.push([name, this.parse(field["type"], ns)]);
        }
        return node;
      }
      if (t === "enum") {
        const symbols = o["symbols"];
        if (!Array.isArray(symbols) || !symbols.every((s) => typeof s === "string" && AVRO_NAME.test(s))
          || new Set(symbols).size !== symbols.length) {
          throw this.fail(`the enum ${full} has the symbols ${JSON.stringify(symbols)}`);
        }
        const node: AvroNode = { type: "enum", props, name: full, symbols: symbols as string[] };
        this.define(full, node);
        return node;
      }
      const size = o["size"];
      if (typeof size !== "number" || !Number.isInteger(size) || size < 0 || isDouble(o, "size")) {
        throw this.fail(`the fixed ${full} has the size ${JSON.stringify(size)}`);
      }
      const node: AvroNode = { type: "fixed", props, name: full, size };
      this.define(full, node);
      return node;
    }
    if (t === "array") {
      if (!("items" in o)) {
        throw this.fail("an array with no items");
      }
      return { type: "array", props, name: "", items: this.parse(o["items"], space) };
    }
    if (t === "map") {
      if (!("values" in o)) {
        throw this.fail("a map with no values");
      }
      return { type: "map", props, name: "", values: this.parse(o["values"], space) };
    }
    return this.parse(t, space); // a named type, written as {"type": "<name>"}
  }
}

function avroParse(document: string): AvroNode {
  let value: unknown;
  try {
    value = parseJson(document);
  } catch (e) {
    throw new Error(`not an Avro schema: not JSON: ${e instanceof Error ? e.message : String(e)}`);
  }
  return new AvroParser().parse(value, "");
}

function whole(holder: Dict, key: string, what: string): number {
  const v = holder[key];
  if (typeof v === "number" && Number.isInteger(v) && !isDouble(holder, key) && BigInt(v) >= -LONG && BigInt(v) < LONG) {
    return v;
  }
  throw new Error(`not an Avro schema: a decimal's ${what} must be an integer, not ${JSON.stringify(v)}`);
}

function logical(node: AvroNode, out: string[]): void {
  const logicalType = node.props["logicalType"];
  if (typeof logicalType !== "string") {
    return;
  }
  out.push(`,"logicalType":${canonicalJson(logicalType)}`);
  if (logicalType === "decimal") {
    const precision = whole(node.props, "precision", "precision");
    const scale = node.props["scale"] === undefined || node.props["scale"] === null ? 0 : whole(node.props, "scale", "scale");
    if (precision < 1 || scale < 0 || scale > precision) {
      throw new Error(`not an Avro schema: a decimal has precision ${precision} and scale ${scale}; the precision must `
        + "be positive and the scale from 0 to it");
    }
    out.push(`,"precision":${precision},"scale":${scale}`);
  }
}

function avroBuild(node: AvroNode, named: Set<string>, out: string[]): void {
  const t = node.type;
  if (t === "union") {
    out.push("[");
    node.branches!.forEach((b, i) => {
      if (i > 0) {
        out.push(",");
      }
      avroBuild(b, named, out);
    });
    out.push("]");
  } else if (t === "array" || t === "map") {
    out.push(`{"type":"${t}"`);
    if (t === "array") {
      out.push(`,"items":`);
      avroBuild(node.items!, named, out);
    } else {
      out.push(`,"values":`);
      avroBuild(node.values!, named, out);
    }
    logical(node, out);
    out.push("}");
  } else if (t === "record" || t === "enum" || t === "fixed") {
    if (named.has(node.name)) {
      out.push(`"${node.name}"`);
      return;
    }
    named.add(node.name);
    out.push(`{"name":"${node.name}","type":"${t}"`);
    if (t === "enum") {
      out.push(`,"symbols":[${node.symbols!.map((s) => `"${s}"`).join(",")}]`);
    } else if (t === "fixed") {
      out.push(`,"size":${node.size!}`);
    } else {
      out.push(`,"fields":[`);
      node.fields!.forEach(([name, f], i) => {
        if (i > 0) {
          out.push(",");
        }
        out.push(`{"name":"${name}","type":`);
        avroBuild(f, named, out);
        out.push("}");
      });
      out.push("]");
    }
    logical(node, out);
    out.push("}");
  } else if (typeof node.props["logicalType"] === "string") {
    out.push(`{"type":"${t}"`);
    logical(node, out);
    out.push("}");
  } else {
    out.push(`"${t}"`);
  }
}

/**
 * The Avro canonical text (`AvroForm.parsingFormWithLogicalTypes`, SPEC §6.1a, L10): the Parsing Canonical Form
 * with each `logicalType`, and a decimal's `precision` and `scale` (0 when absent), kept after the attributes the
 * form keeps. Throws when the text is not an Avro schema.
 */
export function avroCanonical(document: string): string {
  const out: string[] = [];
  avroBuild(avroParse(document), new Set<string>(), out);
  return out.join("");
}

function int32(holder: Dict, key: string): boolean {
  const v = holder[key];
  return typeof v === "number" && Number.isInteger(v) && !isDouble(holder, key) && v >= -(2 ** 31) && v < 2 ** 31;
}

/** The logical type Avro's Java library recognizes on a schema (Avro 1.12), or null. */
function avroLogical(node: AvroNode): string | null {
  const name = node.props["logicalType"];
  const t = node.type;
  if (name === "decimal") {
    const scaleGiven = node.props["scale"] !== undefined;
    if ((t !== "bytes" && t !== "fixed") || !int32(node.props, "precision") || (scaleGiven && !int32(node.props, "scale"))) {
      return null;
    }
    const p = node.props["precision"] as number;
    const s = scaleGiven ? node.props["scale"] as number : 0;
    if (p <= 0 || s < 0 || s > p) {
      return null;
    }
    if (t === "fixed" && p > Math.round(Math.floor(Math.log10(2) * (8 * node.size! - 1)))) {
      return null;
    }
    return name;
  }
  const valid: Record<string, string[]> = { date: ["int"], "time-millis": ["int"], "time-micros": ["long"],
    "timestamp-millis": ["long"], "timestamp-micros": ["long"], "timestamp-nanos": ["long"],
    "local-timestamp-millis": ["long"], "local-timestamp-micros": ["long"], "local-timestamp-nanos": ["long"],
    uuid: ["string", "fixed"] };
  if (typeof name === "string" && valid[name]?.includes(t)) {
    if (name === "uuid" && t === "fixed" && node.size !== 16) {
      return null;
    }
    return name;
  }
  return null;
}

function scalarSchema(type: string, format: string | null = null): Dict {
  const out: Dict = { type };
  if (format) {
    out["format"] = format;
  }
  return out;
}

function objectSchema(properties: Dict, required: string[]): Dict {
  const out: Dict = { type: "object" };
  if (required.length > 0) {
    out["required"] = required;
  }
  out["properties"] = properties;
  return out;
}

function avroJson(node: AvroNode): Dict {
  const logicalType = avroLogical(node);
  if (logicalType === "decimal") {
    const out = scalarSchema("string", "decimal");
    out["x-precision"] = node.props["precision"] as number;
    out["x-scale"] = (node.props["scale"] as number | undefined) ?? 0;
    return out;
  }
  const formats: Record<string, string> = { date: "date", "timestamp-millis": "date-time",
    "timestamp-micros": "date-time", "timestamp-nanos": "date-time", "local-timestamp-millis": "local-date-time",
    "local-timestamp-micros": "local-date-time", "local-timestamp-nanos": "local-date-time", "time-millis": "time",
    "time-micros": "time", uuid: "uuid" };
  if (logicalType !== null && formats[logicalType] !== undefined) {
    return scalarSchema("string", formats[logicalType]!);
  }
  switch (node.type) {
    case "record": {
      const properties: Dict = {};
      const required: string[] = [];
      for (const [name, field] of node.fields!) {
        let f = field;
        let optional = false;
        if (f.type === "union" && f.branches!.some((b) => b.type === "null")) {
          const rest = f.branches!.filter((b) => b.type !== "null");
          optional = true;
          f = rest.length === 1 ? rest[0]! : { type: "union", props: {}, name: "", branches: rest };
        }
        properties[name] = avroJson(f);
        if (!optional) {
          required.push(name);
        }
      }
      return objectSchema(properties, required);
    }
    case "enum": return { enum: [...node.symbols!] };
    case "array": return { type: "array", items: avroJson(node.items!) };
    case "map": return { type: "object" };
    case "union": return { anyOf: node.branches!.map((b) => b.type === "null" ? { type: "null" } : avroJson(b)) };
    case "string": return { type: "string" };
    case "int": case "long": return { type: "integer" };
    case "float": case "double": return { type: "number" };
    case "boolean": return { type: "boolean" };
    case "null": return { type: "null" };
    default: return { contentEncoding: "base64" }; // bytes, fixed
  }
}

/** The JSON Schema an Avro record maps to (`AvroForm.jsonSchema`), titled with the record's name. */
export function avroJsonSchema(document: string): Dict {
  const node = avroParse(document);
  if (node.type !== "record") {
    throw new Error(`Avro: the schema is a ${node.type.toUpperCase()}, not a record`);
  }
  const out = avroJson(node);
  out["title"] = node.name.slice(node.name.lastIndexOf(".") + 1);
  return out;
}

// ------------------------------------------------------------------ Iceberg

const ICEBERG_DECIMAL = /^decimal\(\s*(\d+)\s*,\s*(\d+)\s*\)$/;
const ICEBERG_FIXED = /^fixed\[\s*(\d+)\s*]$/;

function javaString(v: unknown): string {
  if (v === null || v === undefined) {
    return "null";
  }
  return typeof v === "string" ? v : typeof v === "boolean" ? String(v) : canonicalJson(v);
}

/** An Iceberg schema's canonical JSON (`IcebergForm`): the document must be a `struct` with `fields`. */
export function icebergCanonical(document: string): string {
  const schema = jsonObject(document);
  if (schema["type"] !== "struct" || !Array.isArray(schema["fields"])) {
    throw new Error("an Iceberg schema is a struct with fields");
  }
  return canonicalJson(schema);
}

function icebergStruct(struct: Dict, path: string): Dict {
  const fields = struct["fields"];
  if (!Array.isArray(fields)) {
    throw new Error(`Iceberg: ${path} is a struct with no fields`);
  }
  const properties: Dict = {};
  const required: string[] = [];
  for (const f of fields) {
    const field = f as Dict;
    if (field === null || typeof field !== "object" || typeof field["name"] !== "string") {
      throw new Error(`Iceberg: ${path} has a field with no name`);
    }
    const name = field["name"];
    properties[name] = icebergType(field["type"], `${path}/${name}`);
    if (field["required"] === true) {
      required.push(name);
    }
  }
  return objectSchema(properties, required);
}

function icebergType(t: unknown, path: string): Dict {
  if (t !== null && typeof t === "object" && !Array.isArray(t)) {
    const nested = t as Dict;
    switch (nested["type"]) {
      case "struct": return icebergStruct(nested, path);
      case "list": {
        const element = icebergType(nested["element"], `${path}/element`);
        if (nested["element-required"] === false && typeof element["type"] === "string") {
          element["type"] = [element["type"], "null"];
        }
        return { type: "array", items: element };
      }
      case "map": return { type: "object" };
      default:
        throw new Error(`Iceberg: ${path} has the type ${javaString(nested["type"])}, which Iceberg does not have`);
    }
  }
  const name = javaString(t).trim();
  const decimal = ICEBERG_DECIMAL.exec(name);
  if (decimal !== null) {
    const out = scalarSchema("string", "decimal");
    out["x-precision"] = Number(decimal[1]);
    out["x-scale"] = Number(decimal[2]);
    return out;
  }
  if (ICEBERG_FIXED.test(name) || name === "binary") {
    return { contentEncoding: "base64" };
  }
  const simple: Record<string, [string, string | null]> = { boolean: ["boolean", null], int: ["integer", null],
    long: ["integer", null], float: ["number", null], double: ["number", null], date: ["string", "date"],
    time: ["string", "time"], timestamp: ["string", "local-date-time"], timestamp_ns: ["string", "local-date-time"],
    timestamptz: ["string", "date-time"], timestamptz_ns: ["string", "date-time"], string: ["string", null],
    uuid: ["string", "uuid"] };
  if (simple[name] !== undefined) {
    return scalarSchema(...simple[name]!);
  }
  if (name === "variant" || name === "unknown") {
    return {};
  }
  throw new Error(`Iceberg: ${path} has the type ${name}, which Iceberg does not have`);
}

/** The JSON Schema of an Iceberg struct (`IcebergForm.jsonSchema`). */
export function icebergJsonSchema(document: string): Dict {
  const schema = jsonObject(document);
  if (schema["type"] !== "struct") {
    throw new Error("Iceberg: # is not a struct");
  }
  return icebergStruct(schema, "#");
}

// ------------------------------------------------------------------ CSVW

const CSVW_CONTEXT = "http://www.w3.org/ns/csvw";
const ENUM_PATTERN = /^\^\(\?:([\s\S]*)\)\$$/;

function csvwColumns(table: Dict): unknown[] {
  const context = table["@context"];
  const csvw = context === CSVW_CONTEXT || (Array.isArray(context) && context.length > 0 && context[0] === CSVW_CONTEXT);
  const schema = table["tableSchema"] as Dict | undefined;
  if (!csvw || schema === null || typeof schema !== "object" || Array.isArray(schema) || !Array.isArray(schema["columns"])) {
    throw new Error("CSVW metadata names the CSVW context and a tableSchema with columns");
  }
  return schema["columns"] as unknown[];
}

/** CSVW metadata's canonical JSON (`CsvwForm`): it must name the CSVW context and a `tableSchema` with `columns`. */
export function csvwCanonical(document: string): string {
  const table = jsonObject(document);
  csvwColumns(table);
  return canonicalJson(table);
}

function enumOfPattern(pattern: string): string[] | null {
  const m = ENUM_PATTERN.exec(pattern);
  if (m === null) {
    return null;
  }
  const out: string[] = [];
  let current = "";
  const body = m[1]!;
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c === "\\" && i + 1 < body.length) {
      const next = body[++i]!;
      if (!"\\.[]{}()*+?^$|".includes(next)) {
        return null;
      }
      current += next;
    } else if (c === "|") {
      out.push(current);
      current = "";
    } else if ("\\.[]{}()*+?^$".includes(c)) {
      return null;
    } else {
      current += c;
    }
  }
  out.push(current);
  return out;
}

function csvwCell(datatype: unknown, path: string): Dict {
  const facets = datatype !== null && typeof datatype === "object" && !Array.isArray(datatype) ? datatype as Dict : {};
  const base = datatype === undefined || datatype === null ? "string"
    : typeof datatype === "object" && !Array.isArray(datatype) ? (datatype as Dict)["base"] : datatype;
  const name = base === undefined || base === null ? "string" : javaString(base);
  const strings = ["string", "normalizedString", "token", "anyURI", "language", "Name", "NMTOKEN", "xml", "html"];
  const integers = ["integer", "int", "long", "short", "byte", "nonNegativeInteger", "positiveInteger",
    "nonPositiveInteger", "negativeInteger", "unsignedLong", "unsignedInt", "unsignedShort", "unsignedByte"];
  let out: Dict;
  if (strings.includes(name)) {
    out = scalarSchema("string");
  } else if (integers.includes(name)) {
    out = scalarSchema("integer");
  } else if (name === "decimal") {
    out = scalarSchema("string", "decimal");
  } else if (name === "double" || name === "float" || name === "number") {
    out = scalarSchema("number");
  } else if (name === "boolean") {
    out = scalarSchema("boolean");
  } else if (name === "date") {
    out = scalarSchema("string", "date");
  } else if (name === "dateTimeStamp") {
    out = scalarSchema("string", "date-time");
  } else if (name === "dateTime" || name === "datetime") {
    out = scalarSchema("string", "local-date-time");
  } else if (name === "time") {
    out = scalarSchema("string", "time");
  } else if (name === "json" || name === "any") {
    out = {};
  } else {
    throw new Error(`CSVW: ${path} has the datatype ${name}, which this reading does not map`);
  }
  const kind = javaString(out["type"]);
  for (const facet of ["minLength", "maxLength"]) {
    if (typeof facets[facet] === "number") {
      out[facet] = facets[facet] as number;
    }
  }
  if (kind === "integer" || kind === "number") {
    for (const facet of ["minimum", "maximum"]) {
      if (typeof facets[facet] === "number") {
        out[facet] = facets[facet] as number;
      }
    }
  }
  const text = ["string", "normalizedString", "token", "anyURI", "language", "Name", "NMTOKEN"].includes(name);
  if (typeof facets["format"] === "string" && text) {
    const choices = enumOfPattern(facets["format"]);
    if (choices !== null) {
      delete out["type"];
      out["enum"] = choices;
    } else {
      out["pattern"] = facets["format"];
    }
  }
  return out;
}

/** The JSON Schema of CSVW metadata's columns (`CsvwForm.jsonSchema`). */
export function csvwJsonSchema(document: string): Dict {
  const table = jsonObject(document);
  const properties: Dict = {};
  const required: string[] = [];
  for (const c of csvwColumns(table)) {
    const column = c as Dict;
    if (column === null || typeof column !== "object" || Array.isArray(column) || column["virtual"] === true) {
      continue;
    }
    const titles = column["titles"];
    const named = column["name"] !== undefined && column["name"] !== null ? column["name"]
      : Array.isArray(titles) && titles.length > 0 ? titles[0] : titles;
    if (typeof named !== "string") {
      throw new Error("CSVW: a column has neither a name nor a title");
    }
    properties[named] = csvwCell(column["datatype"], `#/${named}`);
    if (column["required"] === true) {
      required.push(named);
    }
  }
  const out = objectSchema(properties, required);
  return typeof table["@id"] === "string" ? { $id: table["@id"], ...out } : out;
}

// ------------------------------------------------------------------ the forms

type Form = { canonical(document: string): string; jsonSchema(document: string): Dict };

/** Each canonical form a TypeScript peer holds: its canonical text and the JSON Schema of a document. */
export const FORMS: ReadonlyMap<string, Form> = new Map<string, Form>([
  [CANONICAL, { canonical: (text) => canonicalJson(jsonObject(text)), jsonSchema: jsonObject }],
  [MALLI, { canonical: canonicalEdnText, jsonSchema: (text) => jsonSchemaOfMalli(readEdn(text)) }],
  [AVRO, { canonical: avroCanonical, jsonSchema: avroJsonSchema }],
  [ICEBERG, { canonical: icebergCanonical, jsonSchema: icebergJsonSchema }],
  [CSVW, { canonical: csvwCanonical, jsonSchema: csvwJsonSchema }],
]);

/** Whether this peer holds a canonical form (Parquet and Turtle are Java's). */
export function holds(form: string): boolean {
  return FORMS.has(form);
}

function formOf(form: string): Form {
  const found = FORMS.get(form);
  if (found === undefined) {
    throw new Error(`${form} is not a canonical form a TypeScript peer holds`);
  }
  return found;
}

/** A document's canonical text in its form; its UTF-8 bytes are the digest's. Throws when the form is not held. */
export function canonicalText(form: string, document: string): string {
  return formOf(form).canonical(document);
}

/** A canonical document's digest: `sha256:` and the hex SHA-256 of its canonical bytes. */
export function formDigest(form: string, document: string): string {
  return `sha256:${bytes.toHex(cryptoPort().sha256(bytes.utf8(canonicalText(form, document))))}`;
}

/** The JSON Schema a document of a lossless form maps to, which its items are checked through. */
export function formJsonSchema(form: string, document: string): Dict {
  return formOf(form).jsonSchema(document);
}
