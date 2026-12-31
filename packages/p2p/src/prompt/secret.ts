// Copyright 2026 Ix Infrastructure Inc.
//
// A hidden prompt for secrets (the 24-word backup phrase): the typed answer
// must not reach the terminal or scrollback. It uses the callback readline
// interface, whose `_writeToOutput` hook its internal writer calls. The
// readline/promises wrapper keeps its own interface, so overriding
// `_writeToOutput` on it does not stop the echo (Node 22).

import { createInterface } from "node:readline";

/** What the secret prompt needs of stdin (a tty.ReadStream, or a fake in tests). */
export interface SecretInput {
  isTTY?: boolean;
  setRawMode?(on: boolean): unknown;
}

/** What it needs of stdout (process.stdout, or a fake in tests). */
export interface SecretOutput {
  write(s: string): unknown;
}

/** Asks `question` and resolves with the answer, without writing the typed answer to `output`. */
export function promptSecret(question: string, input: SecretInput = process.stdin, output: SecretOutput = process.stdout): Promise<string> {
  output.write(question);
  const rl = createInterface({
    input: input as unknown as NodeJS.ReadableStream,
    output: output as unknown as NodeJS.WritableStream,
    terminal: true,
  });
  (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput = () => {};
  return new Promise<string>((resolve, reject) => {
    rl.once("close", () => reject(new Error("closed before an answer")));
    rl.question("", (answer) => resolve(answer));
  }).finally(() => {
    rl.close();
    output.write("\n");
  });
}
