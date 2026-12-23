// Copyright 2026 Ix Infrastructure Inc.
// Run with node --test scripts/readme.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../", import.meta.url);
const readme = readFileSync(new URL("README.md", root), "utf8").replaceAll("\r\n", "\n");
const section = readme.split(/^## /m).find((part) => part.startsWith("How it works\n"));

test("the README avoids Mermaid fences that GitHub Mobile displays as code", () => {
  const fences = readme.match(/^[ \t]*(?:`{3,}|~{3,})[ \t]*mermaid\b/gim);
  assert.equal(fences, null, "Use a static diagram in the README for GitHub Mobile");
});

test("How it works embeds a local PNG with a text alternative for message delivery", () => {
  assert.ok(section, "Missing How it works section");
  const image = section.match(/^!\[([^\]\n]*)\]\((docs\/assets\/[\w.-]+\.png)\)$/m);
  assert.ok(image, "Use a regular Markdown image so the diagram works without scripts");
  const [, alt, path] = image;
  assert.match(alt, /encrypt/i);
  assert.match(alt, /relay/i);
  assert.match(alt, /decrypt/i);

  const png = readFileSync(new URL(path, root));
  assert.equal(png.subarray(0, 16).toString("hex"), "89504e470d0a1a0a0000000d49484452", "Invalid PNG header");
  assert.ok(png.includes("IDAT"), "Missing PNG image data");
  assert.equal(png.subarray(-12).toString("hex"), "0000000049454e44ae426082", "Missing PNG end chunk");
});
