import { describe, expect, test } from "bun:test";
import { Buffer } from "node:buffer";

import {
  isOpusSilencePacket,
  protectOpusFrame,
  unprotectOpusFrame,
} from "../../src/internal/media/opus-frame.ts";

const KEY = fromHex("000102030405060708090a0b0c0d0e0f");
const PLAINTEXT = fromHex("0dc5aedd5bdc3f20be5697e54dd1f437");

describe("DAVE v1 Opus frame protection", () => {
  test("matches the pinned libdave v1.1.1 differential fixture", async () => {
    const fixture = (await Bun.file(
      new URL(
        "../fixtures/libdave-v1.1.1/opus-static-key.json",
        import.meta.url,
      ),
    ).json()) as {
      readonly encrypted: string;
      readonly key: string;
      readonly nonce: number;
      readonly plaintext: string;
    };

    const protectedResult = protectOpusFrame(
      fromHex(fixture.key),
      fixture.nonce,
      fromHex(fixture.plaintext),
    );

    expect(toHex(protectedResult.frame)).toBe(fixture.encrypted);
    expect(unprotectOpusFrame(fromHex(fixture.key), protectedResult.frame)).toEqual(
      {
        frame: fromHex(fixture.plaintext),
        nonce: fixture.nonce,
        ok: true,
        protection: "encrypted",
      },
    );
  });

  test("passes the special Opus silence packet through in both directions", () => {
    const silence = Uint8Array.of(0xf8, 0xff, 0xfe);
    const protectedResult = protectOpusFrame(KEY, 99, silence);
    const unprotectedResult = unprotectOpusFrame(KEY, silence);

    expect(isOpusSilencePacket(silence)).toBe(true);
    expect(isOpusSilencePacket(Uint8Array.of(0xf8, 0xff))).toBe(false);
    expect(protectedResult).toEqual({
      frame: silence,
      protection: "passthrough",
    });
    expect(protectedResult.frame).not.toBe(silence);
    expect(unprotectedResult).toEqual({
      frame: silence,
      ok: true,
      protection: "passthrough",
    });
    if (unprotectedResult.ok) {
      expect(unprotectedResult.frame).not.toBe(silence);
    }
  });

});

describe("DAVE v1 Opus frame rejection", () => {
  const protectedFrame = encryptedFrame(KEY, 1, PLAINTEXT);
  const supplementalSizeOffset = protectedFrame.length - 3;

  test("drops tampered frames", () => {
    const cases = [
      ["authentication_failed", (frame: Uint8Array) => flip(frame, 0)],
      ["authentication_failed", (frame: Uint8Array) => flip(frame, PLAINTEXT.length)],
      ["authentication_failed", (frame: Uint8Array) => flip(frame, PLAINTEXT.length + 8)],
      ["malformed_frame", (frame: Uint8Array) => setByte(frame, supplementalSizeOffset, 0)],
      ["malformed_frame", (frame: Uint8Array) => flip(frame, frame.length - 2)],
      ["malformed_frame", (frame: Uint8Array) => flip(frame, frame.length - 1)],
    ] as const;

    for (const [expected, mutate] of cases) {
      expect(unprotectOpusFrame(KEY, mutate(protectedFrame))).toEqual({
        action: "drop",
        ok: false,
        reason: expected,
      });
    }
  });
});

function encryptedFrame(
  key: Uint8Array,
  nonce: number,
  plaintext: Uint8Array,
): Uint8Array {
  const result = protectOpusFrame(key, nonce, plaintext);
  if (result.protection !== "encrypted") {
    throw new Error("Test plaintext unexpectedly selected passthrough");
  }

  return result.frame;
}

function flip(input: Uint8Array, index: number): Uint8Array {
  const copy = input.slice();
  copy[index] = copy[index]! ^ 0x01;
  return copy;
}

function setByte(input: Uint8Array, index: number, value: number): Uint8Array {
  const copy = input.slice();
  copy[index] = value;
  return copy;
}

function fromHex(value: string): Uint8Array {
  return Uint8Array.from(Buffer.from(value, "hex"));
}

function toHex(value: Uint8Array): string {
  return Buffer.from(value).toString("hex");
}
