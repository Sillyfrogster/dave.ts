import { describe, expect, test } from "bun:test";

import {
  OpusMediaReceiver,
  OpusMediaSender,
} from "../../src/internal/media/opus-media-cryptor.ts";
import { readEncryptedOpusNonce } from "../../src/internal/media/opus-frame.ts";
import { ManualClock } from "../../src/internal/time/clock.ts";

const BASE_SECRET = Uint8Array.from(
  { length: 16 },
  (_value, index) => index,
);
const OPUS_FRAME = Uint8Array.of(0x78, 0x11, 0x22, 0x33, 0x44);
const SILENCE = Uint8Array.of(0xf8, 0xff, 0xfe);

describe("DAVE Opus media cryptors", () => {
  test("round-trips a frame and rejects its replay", () => {
    const sender = new OpusMediaSender(BASE_SECRET);
    const receiver = new OpusMediaReceiver(BASE_SECRET, new ManualClock());

    const protectedResult = sender.protect(OPUS_FRAME);
    expect(protectedResult.protection).toBe("encrypted");
    expect(readEncryptedOpusNonce(protectedResult.frame)).toBe(1);

    expect(receiver.unprotect(protectedResult.frame)).toEqual({
      frame: OPUS_FRAME,
      nonce: 1,
      ok: true,
      protection: "encrypted",
    });
    expect(receiver.unprotect(protectedResult.frame)).toEqual({
      action: "drop",
      ok: false,
      reason: "replayed",
    });
  });

  test("does not burn replay state after failed authentication", () => {
    const sender = new OpusMediaSender(BASE_SECRET);
    const receiver = new OpusMediaReceiver(BASE_SECRET, new ManualClock());
    const protectedResult = sender.protect(OPUS_FRAME);
    const tampered = protectedResult.frame.slice();
    tampered[0] = tampered[0]! ^ 0x01;

    expect(receiver.unprotect(tampered)).toEqual({
      action: "drop",
      ok: false,
      reason: "authentication_failed",
    });
    expect(receiver.unprotect(protectedResult.frame)).toEqual({
      frame: OPUS_FRAME,
      nonce: 1,
      ok: true,
      protection: "encrypted",
    });
  });

  test("does not consume an outbound nonce for plaintext silence", () => {
    const sender = new OpusMediaSender(BASE_SECRET);
    const receiver = new OpusMediaReceiver(BASE_SECRET, new ManualClock());

    expect(sender.protect(SILENCE)).toEqual({
      frame: SILENCE,
      protection: "passthrough",
    });
    expect(receiver.unprotect(SILENCE)).toEqual({
      frame: SILENCE,
      ok: true,
      protection: "passthrough",
    });
    expect(readEncryptedOpusNonce(sender.protect(OPUS_FRAME).frame)).toBe(1);
  });

  test("closes both directions idempotently", () => {
    const sender = new OpusMediaSender(BASE_SECRET);
    const receiver = new OpusMediaReceiver(BASE_SECRET, new ManualClock());

    sender.close();
    sender.close();
    receiver.close();
    receiver.close();

    expect(() => sender.protect(SILENCE)).toThrow("closed");
    expect(() => receiver.unprotect(SILENCE)).toThrow("closed");
  });
});
