// Copyright 2026 Ix Infrastructure Inc.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, it, vi } from "vitest";
import { main } from "../cli.js";
import { CHECK_DOCS, DOCS_BASE, doctorDocs, formatDoctor, summarize, type Check } from "../doctor.js";
import type { App } from "../app.js";

afterEach(() => { process.exitCode = 0; });

const root = fileURLToPath(new URL("../../../../", import.meta.url));

/** GitHub's heading anchors: lower case, punctuation dropped (`-` and `_` kept), spaces to `-`. */
function anchorsOf(path: string): string[] {
  const headings = readFileSync(join(root, path), "utf8").split(/\r?\n/).filter((line) => /^#{1,6} /.test(line));
  return headings.map((heading) => heading.replace(/^#+ /, "").trim().toLowerCase().replace(/[^\p{L}\p{N}_\-\s]/gu, "").replace(/\s/g, "-"));
}

/** Checks with no section that explains them, on purpose (see CHECK_DOCS). */
const NO_DOCS = new Set(["user", "pending-heads", "inbound", "inbound-old", "blocked", "held:", "features", "graph:", "ix-memory-root"]);

it("links every mapped check to a heading that exists in this repository", () => {
  expect(Object.keys(CHECK_DOCS).length).toBeGreaterThan(0);
  for (const [key, page] of Object.entries(CHECK_DOCS)) {
    expect(page, key).toMatch(/^[A-Za-z0-9_./-]+\.md#[a-z0-9_-]+$/);
    const [path, anchor] = page.split("#");
    expect(anchorsOf(path), key).toContain(anchor);
    const id = key.endsWith(":") ? `${key}wss://example.test/v3` : key;
    expect(doctorDocs(id), key).toBe(`${DOCS_BASE}${page}`);
  }
});

it("maps every check id doctor.ts emits, or leaves it out on purpose", () => {
  const src = readFileSync(join(root, "packages/p2p/src/doctor.ts"), "utf8");
  const ids = new Set<string>();
  for (const m of src.matchAll(/\.add\(\s*"([a-z-]+)"/g)) ids.add(m[1]);
  for (const m of src.matchAll(/\.add\(\s*`([a-z-]+):/g)) ids.add(`${m[1]}:`);
  for (const m of src.matchAll(/const \w+ = `([a-z-]+):\$\{/g)) ids.add(`${m[1]}:`);
  for (const m of src.matchAll(/\["(sandbox-[a-z]+)",/g)) ids.add(m[1]);
  expect(ids).toContain("relay:");
  expect(ids).toContain("sandbox-codex");
  expect(ids).toContain("key-storage");
  for (const id of ids) expect(Object.hasOwn(CHECK_DOCS, id) || NO_DOCS.has(id), `${id} needs a CHECK_DOCS entry, or a place in NO_DOCS`).toBe(true);
  for (const id of NO_DOCS) expect(Object.hasOwn(CHECK_DOCS, id), id).toBe(false);
});

it("never builds a link from the variable part of an id", () => {
  expect(doctorDocs("unmapped-future-check")).toBeUndefined();
  expect(doctorDocs("constructor")).toBeUndefined();
  expect(doctorDocs("__proto__")).toBeUndefined();
  expect(doctorDocs("toString:")).toBeUndefined();
  expect(doctorDocs("held:x")).toBeUndefined();
  // A relay URL or session id after the family changes nothing; a family alone is not a prefixed id.
  expect(doctorDocs("relay:https://evil.example/#x")).toBe(doctorDocs("relay:wss://example.test/v3"));
  expect(doctorDocs("relay")).toBeUndefined();
  expect(doctorDocs("shared:clock")).toBe(doctorDocs("shared:s1"));
  expect(doctorDocs("version:did")).not.toBe(doctorDocs("version"));
  for (const page of Object.values(CHECK_DOCS)) expect(`${DOCS_BASE}${page}`.startsWith("https://github.com/ix-infrastructure/Peer2Peer/blob/main/")).toBe(true);
});

it("shows links for failing and unknown checks, without changing successful output", () => {
  const docs = doctorDocs("relay:wss://example.test/v3")!;
  const checks: Check[] = [
    { id: "relay:example", status: "fail", title: "relay", detail: "offline", fix: "check the relay", docs },
    { id: "clock", status: "unknown", title: "clock", detail: "no response", docs: doctorDocs("clock") },
    { id: "identity", status: "ok", title: "identity", detail: "valid", docs: doctorDocs("identity") },
  ];
  const text = formatDoctor({ scope: "device", version: "0.1.0", checks, summary: summarize(checks) });
  expect(text).toContain(`    fix: check the relay\n    see: ${docs}`);
  expect(text).toContain(`    see: ${doctorDocs("clock")}`);
  expect(text).not.toContain(`see: ${doctorDocs("identity")}`);
});

it("preserves docs in CLI JSON and prints the same link in human output", async () => {
  const docs = doctorDocs("relays")!;
  const checks: Check[] = [{ id: "relays", status: "fail", title: "relays", detail: "none", docs }];
  const result = { scope: "device" as const, version: "0.1.0", checks, summary: summarize(checks) };
  const out: string[] = [];
  const app = { close: async () => {} } as unknown as App;
  const deps = { env: {}, io: { out: (line: string) => out.push(line), err: vi.fn() }, makeApp: () => app, ops: { doctor: vi.fn(async () => result) } };
  expect(await main(["doctor", "--json"], deps)).toBe(0);
  expect(JSON.parse(out.pop()!).checks[0]).toEqual({ id: "relays", status: "fail", title: "relays", detail: "none", docs });
  expect(await main(["doctor"], deps)).toBe(0);
  expect(out.pop()).toContain(`    see: ${docs}`);
});
