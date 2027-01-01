// Copyright 2026 Ix Infrastructure Inc.

import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { main } from "../cli.js";

const dirs: string[] = [];
afterEach(() => {
  process.exitCode = 0;
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function completion(args: string[]) {
  const out: string[] = [];
  const err: string[] = [];
  const makeApp = vi.fn(() => {
    throw new Error("completion must not open an application");
  });
  const parent = mkdtempSync(join(tmpdir(), "p2p-completion-"));
  dirs.push(parent);
  const home = join(parent, "home");
  const code = await main(args, {
    env: { P2P_HOME: home, P2P_EXTENSIONS: "not-an-installed-extension" },
    io: { out: (s) => out.push(s), err: (s) => err.push(s) },
    makeApp,
  });
  expect(makeApp).not.toHaveBeenCalled();
  expect(existsSync(home)).toBe(false);
  return { code, out: out.join("\n"), err };
}

it("prints a bash completion script with subcommands and flags, and no hidden commands", async () => {
  const r = await completion(["completion", "bash"]);
  expect(r.code).toBe(0);
  expect(r.err).toEqual([]);
  expect(r.out).toContain("complete -F _p2p_completions p2p");
  expect(r.out).toContain("'invite'");
  expect(r.out).toContain("'circle'");
  expect(r.out).toContain("'create'");
  expect(r.out).toContain("'--json'");
  expect(r.out).not.toContain("'home'");
});

it("prints a zsh completion script with subcommands and flags, and no hidden commands", async () => {
  const r = await completion(["completion", "zsh"]);
  expect(r.code).toBe(0);
  expect(r.err).toEqual([]);
  expect(r.out).toContain("#compdef p2p");
  expect(r.out).toContain("compdef _p2p p2p");
  expect(r.out).toContain("'invite'");
  expect(r.out).toContain("'circle'");
  expect(r.out).toContain("'create'");
  expect(r.out).toContain("'--json'");
  expect(r.out).not.toContain("'home'");
});

it("prints a fish completion script with subcommands and flags, and no hidden commands", async () => {
  const r = await completion(["completion", "fish"]);
  expect(r.code).toBe(0);
  expect(r.err).toEqual([]);
  expect(r.out).toContain("complete -c p2p -f -a '(__p2p_complete)'");
  expect(r.out).toContain("'invite'");
  expect(r.out).toContain("'circle'");
  expect(r.out).toContain("'create'");
  expect(r.out).toContain("'--json'");
  expect(r.out).not.toContain("'home'");
});

it("exits 1 with a usage error for an unknown shell", async () => {
  const r = await completion(["completion", "tcsh"]);
  expect(r.code).toBe(1);
  expect(r.out).toBe("");
  expect(r.err.join("\n")).toContain("unknown shell 'tcsh'");
  expect(r.err.join("\n")).toContain("bash, zsh, fish");
});
