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
 * The repository's text is public (rule B, 2026-12-22): no file cites a platform-only design document, and none names
 * the platform. The list of platform-only documents and the rule's wording live once, in `platform-documents.txt`
 * beside this test. Every text file git lists (tracked, or new and not ignored) is read: sources and their comments,
 * docs, READMEs, the CHANGELOG and the files that ship. Build output, binary files, the list and this test are not.
 * Outside a git checkout (a packed tarball) there is nothing to check, and the test passes.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const LIST = "test/platform-documents.txt";
const SELF = "test/public-text.test.ts";
const SKIPPED_DIRS = new Set(["node_modules", "build", "dist", "target", ".git", "coverage"]);

/** The platform-only document names of the list: one per line, `#` lines and blank lines left out. */
function documents(listText: string): string[] {
  return listText.split("\n").map(line => line.trim()).filter(line => line !== "" && !line.startsWith("#"));
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** A reference to a platform-only document: `srad/` and a name, a name and `.md`, `.html` or `§`, or `a2ui-remix`. */
function documentPattern(names: string[]): RegExp {
  const alt = [...names].sort((a, b) => b.length - a.length).map(escape).join("|");
  return new RegExp(`(?<![A-Za-z0-9_-])(?:srad/(?:bma-[A-Za-z0-9-]+|${alt})(?![A-Za-z0-9_-])`
    + `|(?:bma-[A-Za-z0-9-]+|${alt})(?:\\.md|\\.html|\\s?§)|a2ui-remix)`, "g");
}

/** A platform name: the `bma` prefix and its parts, the platform's namespaces, projects and product name. */
const NAMES = new RegExp("(?<![A-Za-z0-9])[Bb][Mm][Aa](?:[-_][A-Za-z0-9]+)*(?![A-Za-z0-9])"
  + "|badmonkey\\.ai/(?:ns|console|platform|package|ucp)(?![A-Za-z0-9])|enterprise-(?:platform|runtime)"
  + "|[Bb]ad [Mm]onkey [Aa]gentic [Aa][Ii] [Pp]latform|(?<![A-Za-z])Evolution(?![A-Za-z])", "g");

interface Finding { file: string; line: number; text: string }

/** The files git lists under a root, tracked or new and not ignored; null outside a git checkout. */
function listed(root: string): string[] | null {
  try {
    const out = execFileSync("git", ["ls-files", "-co", "--exclude-standard", "-z"], { cwd: root, encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"], maxBuffer: 64 * 1024 * 1024 });
    return out.split("\0").filter(file => file !== "");
  } catch {
    return null;
  }
}

/** Every platform-only document reference and platform name in the public text under a root. */
export function scan(root: string, files: string[], listText: string, skipped: string[]): Finding[] {
  const docs = documentPattern(documents(listText));
  const found: Finding[] = [];
  for (const file of files) {
    if (skipped.includes(file) || file.split("/").slice(0, -1).some(dir => SKIPPED_DIRS.has(dir))) continue;
    const path = join(root, file);
    let bytes: Buffer;
    try {
      if (!statSync(path).isFile() || statSync(path).size > 5_000_000) continue;
      bytes = readFileSync(path);
    } catch {
      continue;
    }
    if (bytes.subarray(0, 8192).includes(0)) continue;
    bytes.toString("utf8").split("\n").forEach((line, index) => {
      for (const pattern of [docs, NAMES]) {
        pattern.lastIndex = 0;
        for (const match of line.matchAll(pattern)) found.push({ file, line: index + 1, text: match[0] });
      }
    });
  }
  return found;
}

test("the scanner finds each kind of platform reference and leaves an open design document alone", () => {
  const root = mkdtempSync(join(tmpdir(), "public-text-"));
  try {
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/a.ts"), "// the default check (srad/a2ui-remix.md §6.8)\nconst ok = 1;\n");
    writeFileSync(join(root, "README.md"), "See [person subjects](docs/person-subject.md).\n");
    writeFileSync(join(root, "src/b.ts"), "/** as the bma-console does */\n");
    writeFileSync(join(root, "src/c.ts"), "// labels (kismet-life-patterns §10.13)\n");
    writeFileSync(join(root, "src/d.ts"), "// the caught-up signal (srad/replica-caught-up.md §2.5)\n");
    const files = ["src/a.ts", "README.md", "src/b.ts", "src/c.ts", "src/d.ts"];
    const found = scan(root, files, readFileSync(join(ROOT, LIST), "utf8"), []);
    assert.deepEqual(found.map(f => `${f.file}:${f.line}:${f.text}`), [
      "src/a.ts:1:srad/a2ui-remix",
      "README.md:1:person-subject.md",
      "src/b.ts:1:bma-console",
      "src/c.ts:1:kismet-life-patterns §",
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the repository's public text cites no platform-only document and names no platform", () => {
  const files = listed(ROOT);
  if (files === null) return;
  const found = scan(ROOT, files, readFileSync(join(ROOT, LIST), "utf8"), [LIST, SELF]);
  assert.deepEqual(found.map(f => `${f.file}:${f.line}: ${f.text}`), [],
    "rule B (test/platform-documents.txt): say what and why, or cite a SPEC section");
});
