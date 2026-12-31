import { describe, expect, it } from "vitest";
import { consoleDevicePaths } from "../tty-confirm.js";

describe("confirmOnTty console devices", () => {
  it("reaches the Windows console through the device namespace", () => {
    expect(consoleDevicePaths("win32")).toEqual({ input: "\\\\.\\CONIN$", output: "\\\\.\\CONOUT$" });
  });

  it("uses /dev/tty on other platforms", () => {
    expect(consoleDevicePaths("linux")).toEqual({ input: "/dev/tty", output: "/dev/tty" });
    expect(consoleDevicePaths("darwin")).toEqual({ input: "/dev/tty", output: "/dev/tty" });
  });
});
