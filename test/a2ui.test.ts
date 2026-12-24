/*
 * Copyright 2026 Bad Monkey, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * ISSUE-A2uiAppComponents FR-11, FR-12, SR-3 (spiral 6 S6-U-26): the open A2UI records in the TypeScript client
 * encode to the bytes of the Java vectors of agentspaces-a2ui (copied into test/a2ui-vectors), each factory refuses
 * what the Java constructor refuses, the hint rule picks the version, and the builders shape the six components as
 * the Java Surfaces does.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

import { dumps, loads } from "../src/cbor.js";
import { schemaOf, toPayload } from "../src/space.js";
import * as a2ui from "../src/a2ui.js";

const here = dirname(fileURLToPath(import.meta.url));
const dir = join(here, "..", "..", "test", "a2ui-vectors");
const vector = (name: string) => ({ json: JSON.parse(readFileSync(join(dir, name + ".json"), "utf8")), hex: readFileSync(join(dir, name + "_cbor.hex"), "utf8").trim() });
const hexOf = (b: Uint8Array) => Buffer.from(b).toString("hex");

test("each record encodes to the Java vector's bytes, and its bytes decode to its fields", () => {
  const cases: Array<[string, (j: any) => object]> = [
    ["chat_message_v1", j => a2ui.chatMessage(j)], ["chat_message_v2", j => a2ui.chatMessage(j)],
    ["chat_message_v3_confirm", j => a2ui.chatMessage(j)], ["chat_message_v3_answer", j => a2ui.chatMessage(j)],
    ["shared_file_v1", j => a2ui.sharedFile(j)], ["shared_file_v2", j => a2ui.sharedFile(j)],
    ["working_on_v1", j => a2ui.workingOn(j)], ["chat_progress_v1", j => a2ui.chatProgress(j)],
    ["chat_progress_v2_failed", j => a2ui.chatProgress(j)], ["chat_progress_v2_auth", j => a2ui.chatProgress(j)],
  ];
  for (const [name, make] of cases) {
    const v = vector(name);
    const record = make(v.json);
    assert.equal(hexOf(dumps(toPayload(record))), v.hex, name + " pins the canonical bytes");
    assert.deepEqual(JSON.parse(JSON.stringify(loads(Buffer.from(v.hex, "hex")))), v.json, name + " decodes to its fields");
  }
  assert.equal(schemaOf(a2ui.ChatMessage), "https://badmonkey.ai/agentspaces/a2ui/v1/ChatMessage");
  assert.equal(schemaOf(a2ui.ChatProgress), "https://badmonkey.ai/agentspaces/a2ui/v1/ChatProgress");
  assert.ok(!("format" in a2ui.chatMessage({ id: "m", key: "k", at: "2026-11-10T09:00:00Z" })), "a version 1 line carries no version 2 field");
});

test("ChatProgress version 2 takes message, code and the two new states; version 1 refuses them (SPEC §6.1a.7)", () => {
  const at = "2026-11-10T09:00:00Z";
  const v1 = a2ui.chatProgress(vector("chat_progress_v1").json);
  assert.ok(!("message" in v1) && !("code" in v1), "a v1 line carries neither");
  for (const state of ["rejected", "auth-required"]) {
    assert.equal(a2ui.chatProgress({ schemaVersion: 2, key: "k", inReplyTo: "m", agent: "a", at, state }).state, state);
    assert.throws(() => a2ui.chatProgress({ key: "k", inReplyTo: "m", agent: "a", at, state }), /version 1/);
    assert.throws(() => a2ui.workingOn({ agent: "a", since: at, state }), /A2A task states/);
  }
  const bare = a2ui.chatProgress({ schemaVersion: 2, key: "k", inReplyTo: "m", agent: "a", at });
  assert.deepEqual([bare.message, bare.code], ["", ""], "v2 turns absent into empty");
  assert.throws(() => a2ui.chatProgress({ key: "k", inReplyTo: "m", agent: "a", at, message: "why" }), /version 1/);
  assert.throws(() => a2ui.chatProgress({ schemaVersion: 3, key: "k", inReplyTo: "m", agent: "a", at }), /schemaVersion/);
  assert.throws(() => a2ui.chatProgress({ schemaVersion: 2, key: "k", inReplyTo: "m", agent: "a", at, message: "x".repeat(513) }), /512/);
  assert.throws(() => a2ui.chatProgress({ schemaVersion: 2, key: "k", inReplyTo: "m", agent: "a", at, message: "two\nlines" }), /control/);
  for (const bad of ["Model_Refused", "model refused", "-x", "a".repeat(65)]) {
    assert.throws(() => a2ui.chatProgress({ schemaVersion: 2, key: "k", inReplyTo: "m", agent: "a", at, state: "rejected", code: bad }), /code/);
  }
  assert.equal(a2ui.chatProgress({ schemaVersion: 2, key: "k", inReplyTo: "m", agent: "a", at, message: "x".repeat(512), code: "a".repeat(64) }).code, "a".repeat(64));
  // the hint: ChatProgress version 2 needs level 4
  assert.equal(a2ui.A2UI_RECORDS_VERSION, "4");
  assert.equal(a2ui.level("ChatProgress", 2), 4);
  assert.equal(a2ui.versionOf("ChatProgress", [{ "a2ui.records": "3" }]), 1, "a reader at 3 would refuse rejected");
  assert.equal(a2ui.versionOf(a2ui.A2UI_NAMESPACE + "ChatProgress", [{ "a2ui.records": "4" }]), 2);
  assert.equal(a2ui.versionOf("ChatProgress", []), 2);
  assert.equal(a2ui.versionOf("ChatMessage", [{ "a2ui.records": "3" }]), 3);
  assert.equal(a2ui.versionOf("ChatMessage", [{ "a2ui.records": "4" }, {}]), 1);
  assert.equal(a2ui.versionOf("SharedFile", [{ "a2ui.records": "4" }]), 2);
  assert.equal(a2ui.versionOf("WorkingOn", [{ "a2ui.records": "4" }]), 1);
});

test("a record that breaks a bound is refused (SR-3)", () => {
  const at = "2026-11-10T09:00:00Z";
  assert.throws(() => a2ui.sharedFile({ schemaVersion: 2, id: "f", name: "x", at, path: "a/../b" }), /path must be relative/);
  assert.throws(() => a2ui.sharedFile({ schemaVersion: 2, id: "f", name: "x", at, path: "/etc/passwd" }), /path must be relative/);
  assert.throws(() => a2ui.sharedFile({ id: "f", name: "x", at, path: "a" }), /version 1 SharedFile/);
  assert.throws(() => a2ui.chatMessage({ schemaVersion: 2, id: "m", key: "k", at, cites: Array.from({ length: 17 }, (_, i) => ({ file: "f" + i })) }), /at most 16/);
  assert.throws(() => a2ui.chatMessage({ schemaVersion: 2, id: "m", key: "k", at, format: "text/html" }), /format/);
  assert.throws(() => a2ui.chatProgress({ key: "k", inReplyTo: "m", agent: "a", at, steps: Array.from({ length: 21 }, () => ({ label: "s", kind: "read", at })) }), /at most 20/);
  assert.throws(() => a2ui.chatProgress({ key: "k", inReplyTo: "m", agent: "a", at, state: "thinking" }), /A2A task states/);
  assert.throws(() => a2ui.workingOn({ agent: "a", since: at, task: "x".repeat(121) }), /120 characters/);
  assert.throws(() => a2ui.workingOn({ agent: "a", since: at, files: ["a\\b"] }), /path must be relative/);
});

test("version 3 carries a desk's request or a person's answer, and older versions neither (SPEC §6.1a.7, the confirm block)", () => {
  const at = "2026-11-10T09:00:00Z";
  const ask = { invocationId: "inv-7", question: "Refund 250?" };
  const line = a2ui.chatMessage({ schemaVersion: 3, id: "m", key: "leads", at, confirm: ask });
  assert.deepEqual(line.confirm?.options, ["approve", "reject"]);
  assert.equal(line.confirm?.reasons, "optional");
  assert.equal(line.confirm?.quorum, 1);
  assert.ok(!("deadline" in line.confirm!), "a null deadline is left out, as Java leaves it out");
  assert.ok(!("answer" in line));
  assert.ok(!("confirm" in a2ui.chatMessage({ schemaVersion: 3, id: "m", key: "k", at })), "a v3 line with neither block");
  assert.throws(() => a2ui.chatMessage({ schemaVersion: 2, id: "m", key: "k", at, confirm: ask }), /version 3/);
  assert.throws(() => a2ui.chatMessage({ schemaVersion: 3, id: "m", key: "k", at, confirm: ask, answer: { invocationId: "inv-7", verdict: "approve" } }), /not both/);
  assert.throws(() => a2ui.chatMessage({ schemaVersion: 4, id: "m", key: "k", at }), /schemaVersion 1, 2 or 3/);
  assert.throws(() => a2ui.confirm({ invocationId: "", question: "Go?" }), /request/);
  assert.throws(() => a2ui.confirm({ invocationId: "i", question: " " }), /question/);
  assert.throws(() => a2ui.confirm({ invocationId: "i", question: "Go?", kind: "vote" }), /kind/);
  assert.throws(() => a2ui.confirm({ invocationId: "i", question: "Go?", options: ["maybe"] }), /options/);
  assert.throws(() => a2ui.confirm({ invocationId: "i", question: "Go?", reasons: "always" }), /reasons/);
  assert.throws(() => a2ui.confirm({ invocationId: "i", question: "Go?", state: "decided" }), /verdict/);
  assert.throws(() => a2ui.confirm({ invocationId: "i", question: "Go?", verdict: "approved" }), /verdict/);
  assert.throws(() => a2ui.confirm({ invocationId: "i", question: "x".repeat(2001) }), /2000/);
  assert.throws(() => a2ui.answer({ invocationId: "inv-7", verdict: "yes" }), /verdict/);
  assert.throws(() => a2ui.answer({ invocationId: "inv-7", verdict: "approve", amendedArguments: "{}" }), /amend/);
});

test("a writer writes version 2 only when every reader advertises the hint (FR-10)", () => {
  assert.equal(a2ui.versionFor([{ "a2ui.records": "2" }, { "a2ui.records": "3" }]), 2);
  assert.equal(a2ui.versionFor([{ "a2ui.records": "2" }, {}]), 1);
  assert.equal(a2ui.versionFor([{ "a2ui.records": "two" }]), 1);
  assert.equal(a2ui.versionFor([]), 2, "no reader but the writer");
  // by level: the lowest any reader advertises, never above the type's newest
  assert.equal(a2ui.A2UI_RECORDS_VERSION, "4");
  assert.equal(a2ui.versionAt([{ "a2ui.records": "3" }], a2ui.latest("ChatMessage")), 3);
  assert.equal(a2ui.versionAt([{ "a2ui.records": "3" }, { "a2ui.records": "2" }], a2ui.latest(a2ui.A2UI_NAMESPACE + "ChatMessage")), 2);
  assert.equal(a2ui.versionAt([{ "a2ui.records": "3" }], a2ui.latest("SharedFile")), 2);
  assert.equal(a2ui.versionAt([{ "a2ui.records": "3" }, {}], 3), 1);
  assert.equal(a2ui.versionAt([], 3), 3);
});

test("the builders shape the six components as the Java Surfaces does", () => {
  const status = a2ui.titleStatus("/working", "Agent working", "Ready");
  assert.deepEqual(a2ui.titleBar("bar", { "@path": "/app/title" }, "Claims desk", "briefcase", status, [a2ui.titleAction("share", "Share", "share", "share")], "barMenu"), {
    id: "bar", component: "TitleBar", title: { "@path": "/app/title" }, subtitle: "Claims desk", icon: "briefcase", status: { from: "/working", labels: { working: "Agent working", idle: "Ready" } },
    actions: [{ id: "share", label: "Share", icon: "share", action: { name: "share" } }], menu: "barMenu" });
  assert.deepEqual(Object.keys(a2ui.titleBar("bar", "Workbench")), ["id", "component", "title"]);
  const items = [a2ui.menuItem("new-chat", "New chat", "chat.new", { shortcut: "Ctrl+Shift+O" }), a2ui.submenu("share", "Share", [a2ui.menuItem("copy", "Copy link", "share.link")])];
  assert.deepEqual(a2ui.menu("more", a2ui.trigger("overflow", "More"), items), { id: "more", component: "Menu", trigger: { kind: "overflow", label: "More" }, items: [
    { id: "new-chat", label: "New chat", shortcut: "Ctrl+Shift+O", action: { name: "chat.new" } }, { id: "share", label: "Share", items: [{ id: "copy", label: "Copy link", action: { name: "share.link" } }] }] });
  assert.throws(() => a2ui.submenu("a", "A", [items[1]]), /one level/);
  assert.deepEqual(a2ui.split("main", "horizontal", "workbench-main", 720, [a2ui.pane("left", "tree", 0.25, 180, true, "Files"), a2ui.pane("right", "chat", 0.75)]), {
    id: "main", component: "Split", orientation: "horizontal", persist: "workbench-main", stackBelow: 720,
    panes: [{ id: "left", child: "tree", size: 0.25, min: 180, collapsible: true, label: "Files" }, { id: "right", child: "chat", size: 0.75 }] });
  assert.throws(() => a2ui.split("main", "horizontal", "", 0, [a2ui.pane("a", "x", 1)]), /two or three/);
  assert.deepEqual(a2ui.chat("chat", "workbench", "main", { suggestions: ["Summarise the newest file"], attach: true, format: "text/markdown", controls: ["copy", "retry", "stop", "feedback"], preview: "preview" }), {
    id: "chat", component: "Chat", agent: "workbench", key: "main", attach: true, controls: ["copy", "retry", "stop", "feedback"], format: "text/markdown", preview: "preview", suggestions: ["Summarise the newest file"] });
  assert.deepEqual(Object.keys(a2ui.chat("chat", "", "main")), ["id", "component", "key"]);
  assert.throws(() => a2ui.chat("chat", "a", "main", { controls: ["delete"] }), /controls/);
  assert.throws(() => a2ui.chat("chat", "a", "main", { colour: "red" }), /colour/);
  assert.deepEqual(a2ui.fileTree("tree", "/files", { working: "/working", upload: true, chat: "chat" }), { id: "tree", component: "FileTree", reads: "/files", chat: "chat", upload: true, working: "/working" });
  assert.throws(() => a2ui.fileTree("tree", "/files", { actions: ["burn"] }), /actions/);
  assert.deepEqual(a2ui.filePreview("preview", { "@path": "/selected/file" }, { files: "/files", csvRows: 500 }), { id: "preview", component: "FilePreview", file: { "@path": "/selected/file" }, csvRows: 500, files: "/files" });
  assert.throws(() => a2ui.filePreview("preview", "f-1", { maxBytes: 17000000 }), /16 MiB/);
  assert.throws(() => a2ui.filePreview("preview", "f-1", { kinds: ["text/html"] }), /kinds/);
});

test("the builders hold a component to A2UI 1.0 as Java's do", () => {
  // v0.9.1's binding and call are refused wherever they sit, naming the place
  assert.throws(() => a2ui.titleBar("bar", { path: "/title" } as never), /TitleBar\.title binds with A2UI 1\.0's \{"@path"/);
  assert.throws(() => a2ui.filePreview("preview", { path: "/selected/file" } as never), /FilePreview\.file binds/);
  assert.throws(() => a2ui.menuItem("pin", "Pin", "pin", { checked: { path: "/pinned" } }), /Menu\.items\[\]\.checked binds/);
  assert.throws(() => a2ui.menuItem("go", "Go", "go", { context: { row: { call: "now", args: {} } } }), /context\.row calls a function with A2UI 1\.0's \{"@call"/);
  // an action's context keys are names: an entry called path with a literal passes, and 1.0's forms pass
  assert.doesNotThrow(() => a2ui.menu("more", a2ui.trigger("overflow"), [a2ui.menuItem("go", "Go", "go", { context: { path: "/docs/a", row: { "@path": "/row" } } })]));
  // an id is an identifier
  assert.throws(() => a2ui.split("main-split", "horizontal", "", 0, [a2ui.pane("a", "x", 0.5), a2ui.pane("b", "y", 0.5)]), /not an A2UI 1\.0 identifier.*mainSplit/);
  assert.equal(a2ui.componentId("bar_menu"), "bar_menu");
  assert.equal(a2ui.componentId("Überblick2"), "Überblick2");
  // the kept keys take their @; a bare one is named, and the @ ones are options every open component takes
  for (const bare of ["catalogId", "accessibility", "metadata"]) {
    assert.throws(() => a2ui.fileTree("tree", "/files", { [bare]: {} }), new RegExp(`FileTree\\.${bare} is A2UI 1\\.0's @${bare} envelope key`));
  }
  assert.deepEqual(a2ui.fileTree("tree", "/files", { "@accessibility": { label: "Files" } }),
    { id: "tree", component: "FileTree", reads: "/files", "@accessibility": { label: "Files" } });
  // below the top level a single @ is reserved; doubled, it is a literal
  assert.throws(() => a2ui.menuItem("go", "Go", "go", { context: { row: { "@type": "Claim" } } }), /context\.row\.@type is a reserved A2UI 1\.0 key.*@@type/);
  assert.doesNotThrow(() => a2ui.menuItem("go", "Go", "go", { context: { row: { "@@type": "Claim" } } }));
  // a Chat's suggestions: strings, or one 1.0 binding to the agent's rows
  assert.deepEqual(a2ui.chat("chat", "a", "main", { suggestions: { "@path": "/followups" } }).suggestions, { "@path": "/followups" });
  assert.throws(() => a2ui.chat("chat", "a", "main", { suggestions: { path: "/followups" } }), /Chat\.suggestions binds/);
  assert.throws(() => a2ui.chat("chat", "a", "main", { suggestions: { "@path": "/followups", extra: 1 } }), /list of strings or one binding/);
});

test("the work builders shape Stepper, Board, Calendar and RichEditor with their @catalogId", () => {
  const steps = [a2ui.step("policy", "Policy", [a2ui.fieldSpec("policyNumber", "text", { required: true }), a2ui.fieldSpec("peril", "select", { options: ["Water", "Fire"] })]),
    a2ui.step("water", "Water", [a2ui.fieldSpec("waterSource")], { visibleWhen: { field: "peril", eq: "Water" } })];
  assert.deepEqual(a2ui.stepper("wizard", steps, "create_record", { title: "New claim", values: "/draft" }), {
    id: "wizard", component: "Stepper", "@catalogId": "agentspaces-work", steps, submitAction: "create_record", title: "New claim", values: "/draft" });
  const move = a2ui.event("move_claim", { id: { "@path": "id" }, toLane: { "@path": "toLane" } });
  const lanes = [a2ui.lane("Intake"), a2ui.lane("Inspecting", "Inspecting", 12)];
  assert.deepEqual(a2ui.board("claims", "/rows", "status", lanes, { titleField: "insuredName", moveAction: move, filterBy: ["perilType"] }), {
    id: "claims", component: "Board", "@catalogId": "agentspaces-work", rows: "/rows", laneField: "status",
    lanes: [{ value: "Intake" }, { value: "Inspecting", label: "Inspecting", wip: 12 }], filterBy: ["perilType"], moveAction: move, titleField: "insuredName" });
  assert.equal(a2ui.calendar("cal", "/rows", "inspectionDate", "insuredName", { view: "week" }).view, "week");
  assert.deepEqual(a2ui.richEditor("notes", "/record/0/notes", "Notes", { rows: 8 }), {
    id: "notes", component: "RichEditor", "@catalogId": "agentspaces-work", value: "/record/0/notes", label: "Notes", rows: 8 });
  assert.throws(() => a2ui.calendar("cal", "/rows", "d", "t", { view: "year" }), /Calendar\.view takes month, week, day, agenda, not year/);
  assert.throws(() => a2ui.board("b", "/rows", "status", []), /1 to 12 lanes/);
  assert.throws(() => a2ui.board("b", "/rows", "status", [{ value: "A", wip: 0 }]), /wip limit/);
  assert.throws(() => a2ui.stepper("s", [{ id: "a", title: "A", next: "b" }], "go"), /a step has no key next/);
  assert.throws(() => a2ui.richEditor("n", "/x", "Notes", { rows: 41 }), /RichEditor\.rows is at most 40/);
  assert.throws(() => a2ui.fieldSpec("x", "colour" as never), /a field's type is one of/);
});

test("client functions are functionCalls the renderer runs, and a sequence's steps are plain {call, args} or {event}", () => {
  assert.deepEqual(a2ui.clientCall("toggleFilter", { field: "perilType", value: { "@path": "x" } }),
    { functionCall: { "@call": "toggleFilter", args: { field: "perilType", value: { "@path": "x" } } } });
  assert.deepEqual(a2ui.clientCall("closeOverlay"), { functionCall: { "@call": "closeOverlay" } });
  const seq = a2ui.sequence(a2ui.callStep("setValue", { path: "/_page/selectedId", value: { "@path": "_key" } }), a2ui.callStep("openPage", { page: "caseDossier" }),
    a2ui.eventStep("opened", { key: { "@path": "_key" } }));
  assert.deepEqual(seq, { functionCall: { "@call": "sequence", args: { calls: [
    { call: "setValue", args: { path: "/_page/selectedId", value: { "@path": "_key" } } }, { call: "openPage", args: { page: "caseDossier" } },
    { event: { name: "opened", context: { key: { "@path": "_key" } } } }] } } });
  // a component holding a sequence passes the 1.0 walk, which refuses a bare {call} anywhere else
  assert.equal(a2ui.dataTable("cases", [{ key: "claimId", title: "Claim" }], "/rows", { activateAction: seq }).component, "DataTable");
  assert.throws(() => a2ui.clientCall("setValue", { path: "/rows/0", value: 1 }), /setValue writes under \/_page\/ or \/form\/ only/);
  assert.throws(() => a2ui.clientCall("openOverlay", { surface: "s", as: "popup" }), /a drawer or a modal/);
  assert.throws(() => a2ui.clientCall("export", { binding: "/rows", format: "xlsx" }), /export saves csv or png/);
  // export takes the catalog's chart and filterBy too (completeness 0.8.0 S2)
  assert.deepEqual(a2ui.clientCall("export", { binding: "/rows", format: "png", chart: "byPeril" }),
    { functionCall: { "@call": "export", args: { binding: "/rows", format: "png", chart: "byPeril" } } });
  assert.deepEqual(a2ui.clientCall("export", { binding: "/rows", format: "csv", filterBy: ["severity", "region"] }),
    { functionCall: { "@call": "export", args: { binding: "/rows", format: "csv", filterBy: ["severity", "region"] } } });
  assert.throws(() => a2ui.clientCall("export", { binding: "/rows", format: "png", chart: "by peril" }), /export's chart is a component id/);
  assert.throws(() => a2ui.clientCall("export", { binding: "/rows", format: "csv", filterBy: Array.from({ length: 17 }, (_, i) => `f${i}`) }),
    /export's filterBy names at most 16 page filters/);
  assert.throws(() => a2ui.clientCall("toggleFilter", { field: "x" }), /needs the argument value/);
  assert.throws(() => a2ui.clientCall("copy", { value: "x", extra: 1 }), /copy has no argument extra/);
  assert.throws(() => a2ui.sequence(), /a sequence runs 1 to 16 steps/);
  assert.throws(() => a2ui.sequence({ "@call": "setValue", args: { path: "/_page/x" } }), /plain \{call, args\} step/);
  assert.throws(() => a2ui.sequence({ call: "sequence", args: {} }), /a step calls one of/);
  assert.throws(() => a2ui.sequence(...Array.from({ length: 17 }, () => a2ui.callStep("closeOverlay"))), /1 to 16 steps/);
  assert.throws(() => a2ui.functionCall("toggleFilter"), /client function/);
  assert.throws(() => a2ui.functionCall("formatDate"), /renderer runs itself/);
  assert.deepEqual(a2ui.functionCall("lookup", { id: { "@path": "/id" } }), { functionCall: { "@call": "lookup", args: { id: { "@path": "/id" } } } });
  assert.throws(() => a2ui.event("go", { x: { path: "/x" } }), /binds with A2UI 1\.0's/);
});

test("the viz builders take Form v2, the chart marks, table and stat options, and the chrome", () => {
  const f = a2ui.form("form", "update_record", { schemaRef: "urn:example:schema:x", values: "/record/0", errors: "/errors",
    sections: [a2ui.formSection(["name", a2ui.fieldSpec("notes", "textarea")], "Details", 2)] });
  assert.deepEqual(Object.keys(f), ["id", "component", "submitAction", "errors", "schemaRef", "sections", "values"]);
  assert.throws(() => a2ui.form("form", "go", { sections: [{ fields: ["a"], columns: 4 }] }), /1 to 3 columns/);
  const v = a2ui.visualize("byPeril", "/rows", "donut", "perilType", "count", { markAction: a2ui.clientCall("toggleFilter", { field: "perilType", value: { "@path": "perilType" } }),
    filterBy: ["severity"], export: ["png"] });
  assert.equal(v.mark, "donut");
  assert.throws(() => a2ui.visualize("v", "/rows", "pie" as never, "x"), /Visualize\.mark takes/);
  assert.throws(() => a2ui.visualize("v", "/rows", "bar", "x", "y", { export: ["pdf"] }), /Visualize\.export takes csv, png, not pdf/);
  assert.deepEqual(a2ui.stat("total", "Total exposure", { rows: "/rows", op: "sum", field: "estimatedLoss", filterBy: ["perilType"] }), {
    id: "total", component: "Stat", label: "Total exposure", field: "estimatedLoss", filterBy: ["perilType"], op: "sum", rows: "/rows" });
  assert.throws(() => a2ui.stat("s", "S", { rows: "/rows", op: "sum" }), /needs the field/);
  assert.throws(() => a2ui.dataTable("t", [], "/rows", { filterBy: Array.from({ length: 17 }, (_, i) => `f${i}`) }), /at most 16 filter fields/);
  assert.deepEqual(a2ui.drawer("edit", "Edit", "editForm", "/_page/editing", { side: "right" }), {
    id: "edit", component: "Drawer", title: "Edit", child: "editForm", open: "/_page/editing", side: "right" });
  assert.deepEqual(a2ui.filterBar("filters", [{ field: "perilType", label: "Peril" }], "/rows"), {
    id: "filters", component: "FilterBar", fields: [{ field: "perilType", label: "Peril" }], rows: "/rows" });
  assert.deepEqual(a2ui.badge("sev", "High", "danger"), { id: "sev", component: "Badge", text: "High", tone: "danger" });
  assert.deepEqual(a2ui.progressBar("p", "Done", { "@path": "/done" }, 10), { id: "p", component: "ProgressBar", label: "Done", value: { "@path": "/done" }, max: 10 });
  assert.equal((a2ui.breadcrumb("trail", [{ label: "Cases", page: "cases" }, { label: "Claim 42" }]).items as unknown[]).length, 2);
  assert.deepEqual(a2ui.emptyState("none", "No claims", "Nothing yet", "", a2ui.clientCall("openPage", { page: "intake" })), {
    id: "none", component: "EmptyState", title: "No claims", text: "Nothing yet", actionLabel: "No claims", action: { functionCall: { "@call": "openPage", args: { page: "intake" } } } });
  assert.deepEqual(a2ui.diffViewer("d", "a", "b", "json", "split"), { id: "d", component: "DiffViewer", before: "a", after: "b", format: "json", mode: "split" });
  assert.throws(() => a2ui.badge("b", "x", "loud" as never), /Badge\.tone takes/);
  assert.throws(() => a2ui.drawer("d", "T", "bad-id", "/_page/x"), /not an A2UI 1\.0 identifier/);
});
