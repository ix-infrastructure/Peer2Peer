// Copyright 2026 Ix Infrastructure Inc.
//
// The pure base64url and base32 codecs against Node's Buffer and RFC 4648.

import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { b32Decode, b32Encode, b64uDecode, b64uEncode } from "../encoding.js";

describe("b64u", () => {
  it("matches Buffer base64url for every length and round-trips", () => {
    for (let n = 0; n < 70; n++) {
      for (let k = 0; k < 10; k++) {
        const b = new Uint8Array(randomBytes(n));
        const e = b64uEncode(b);
        expect(e).toBe(Buffer.from(b).toString("base64url"));
        expect(b64uDecode(e)).toEqual(b);
      }
    }
  });

  it("decodes exactly as the previous (regex + Map) decoder did: same bytes, same refusals", () => {
    // The decoder before the table lookup, kept here as the reference.
    const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const INDEX = new Map([...ALPHA].map((c, i) => [c, i]));
    const reference = (s: string): Uint8Array | string => {
      if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return "invalid";
      const out = new Uint8Array(Math.floor((s.length * 3) / 4));
      let acc = 0;
      let bits = 0;
      let o = 0;
      for (const c of s) {
        acc = (acc << 6) | INDEX.get(c)!;
        bits += 6;
        if (bits >= 8) {
          bits -= 8;
          out[o++] = (acc >> bits) & 0xff;
        }
        acc &= (1 << bits) - 1;
      }
      return acc !== 0 ? "non-canonical" : out;
    };
    const actual = (s: string): Uint8Array | string => {
      try {
        return b64uDecode(s);
      } catch (e) {
        return /non-canonical/.test((e as Error).message) ? "non-canonical" : "invalid";
      }
    };
    // Every alphabet character and its neighbours, padding, whitespace, non-ASCII, surrogates, NUL.
    const extra = ["=", "+", "/", ".", " ", "\n", "\u0000", "é", "\u00ff", "\u0100", "\ud83d\ude00", "\ud83d", "\u007f", "@", "[", "`", "{"];
    const chars = [...ALPHA, ...extra];
    const rnd = (n: number) => Math.floor(Math.random() * n);
    for (let k = 0; k < 20_000; k++) {
      const len = rnd(14);
      let s = "";
      for (let i = 0; i < len; i++) s += rnd(8) === 0 ? chars[rnd(chars.length)] : ALPHA[rnd(64)];
      expect(actual(s)).toEqual(reference(s));
    }
    for (const c of chars) for (const s of [c, `AA${c}`, `AAA${c}`, `${c}AAA`, `AAAA${c}A`]) expect(actual(s)).toEqual(reference(s));
    const big = Buffer.from(randomBytes(64 * 1024)).toString("base64url");
    expect(actual(big)).toEqual(reference(big));
    expect(actual(big.slice(0, -1) + "=")).toEqual("invalid");
  });

  it("rejects non-canonical trailing bits, padding and bad lengths", () => {
    expect(() => b64uDecode("AB")).toThrow(/non-canonical/);
    expect(() => b64uDecode("AA==")).toThrow(/invalid/);
    expect(() => b64uDecode("AAAAA")).toThrow(/invalid/);
    expect(() => b64uDecode("AA", 2)).toThrow(/expected 2 bytes/);
  });
});

describe("b32", () => {
  it("matches the RFC 4648 test vectors, lowercased and unpadded", () => {
    const vectors: [string, string][] = [
      ["", ""],
      ["f", "my"],
      ["fo", "mzxq"],
      ["foo", "mzxw6"],
      ["foob", "mzxw6yq"],
      ["fooba", "mzxw6ytb"],
      ["foobar", "mzxw6ytboi"],
    ];
    for (const [plain, enc] of vectors) {
      expect(b32Encode(new TextEncoder().encode(plain))).toBe(enc);
      expect(new TextDecoder().decode(b32Decode(enc))).toBe(plain);
    }
  });

  it("round-trips every length", () => {
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(randomBytes(n));
      expect(b32Decode(b32Encode(b))).toEqual(b);
    }
  });

  it("rejects uppercase, padding, impossible lengths and non-canonical bits", () => {
    expect(() => b32Decode("MZXW6")).toThrow(/invalid/);
    expect(() => b32Decode("my======")).toThrow(/invalid/);
    expect(() => b32Decode("m")).toThrow(/invalid/);
    expect(() => b32Decode("mz")).toThrow(/non-canonical/);
  });
});
