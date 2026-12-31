import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { promptSecret } from "../prompt/secret.js";

function fakeTty() {
  const input = new PassThrough() as PassThrough & { isTTY: boolean; setRawMode: (on: boolean) => void };
  input.isTTY = true;
  input.setRawMode = () => {};
  const output = new PassThrough();
  let shown = "";
  output.on("data", (chunk: Buffer) => {
    shown += chunk.toString("utf8");
  });
  return { input, output, shown: () => shown };
}

describe("promptSecret", () => {
  it("reads the answer without writing it to the terminal", async () => {
    const tty = fakeTty();
    const answer = promptSecret("Backup phrase: ", tty.input, tty.output);
    tty.input.write("test words only\r");
    await expect(answer).resolves.toBe("test words only");
    expect(tty.shown()).toContain("Backup phrase: ");
    expect(tty.shown()).not.toContain("test words only");
  });
});
