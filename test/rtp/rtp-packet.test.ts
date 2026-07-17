import { describe, expect, test } from "bun:test";

import {
  decodeRtpPacket,
  encodeOpusRtpPacket,
  extractDecryptedRtpPayload,
} from "../../src/rtp/rtp-packet.js";

const VERSION_FLAG_BYTE = 0x80;
const OPUS_PAYLOAD_TYPE_BYTE = 0x78;

function buildPacket(options: {
  readonly body?: readonly number[];
  readonly csrcCount?: number;
  readonly extensionWords?: number;
  readonly firstByte?: number;
  readonly secondByte?: number;
}): Uint8Array {
  const csrcCount = options.csrcCount ?? 0;
  const hasExtension = options.extensionWords !== undefined;
  const body = options.body ?? [0xaa, 0xbb, 0xcc];

  const header = [
    options.firstByte ??
      VERSION_FLAG_BYTE | (hasExtension ? 0x10 : 0) | csrcCount,
    options.secondByte ?? OPUS_PAYLOAD_TYPE_BYTE,
    0x01, 0x02,
    0x03, 0x04, 0x05, 0x06,
    0x07, 0x08, 0x09, 0x0a,
  ];

  const csrcs = Array.from({ length: csrcCount * 4 }, (_, index) => index);
  const preamble = hasExtension
    ? [0xbe, 0xde, (options.extensionWords! >> 8) & 0xff, options.extensionWords! & 0xff]
    : [];

  return Uint8Array.from([...header, ...csrcs, ...preamble, ...body]);
}

describe("RTP Opus packet codec", () => {
  test("encodes the documented 12-byte header before the payload", () => {
    const packet = encodeOpusRtpPacket({
      payload: Uint8Array.of(0xaa, 0xbb),
      sequence: 0x0102,
      ssrc: 0x0708_090a,
      timestamp: 0x0304_0506,
    });

    expect(Array.from(packet)).toEqual([
      0x80, 0x78,
      0x01, 0x02,
      0x03, 0x04, 0x05, 0x06,
      0x07, 0x08, 0x09, 0x0a,
      0xaa, 0xbb,
    ]);
  });

  test("encodes maximum field values", () => {
    const packet = encodeOpusRtpPacket({
      payload: Uint8Array.of(1),
      sequence: 0xffff,
      ssrc: 0xffff_ffff,
      timestamp: 0xffff_ffff,
    });

    expect(Array.from(packet.subarray(2, 12))).toEqual(
      Array.from({ length: 10 }, () => 0xff),
    );
  });

  test("rejects out-of-range encode fields", () => {
    const valid = {
      payload: Uint8Array.of(1),
      sequence: 0,
      ssrc: 0,
      timestamp: 0,
    };

    const rejected = [
      { ...valid, sequence: -1 },
      { ...valid, sequence: 0x1_0000 },
      { ...valid, sequence: 1.5 },
      { ...valid, timestamp: -1 },
      { ...valid, timestamp: 0x1_0000_0000 },
      { ...valid, ssrc: -1 },
      { ...valid, ssrc: 0x1_0000_0000 },
      { ...valid, payload: new Uint8Array(0) },
      { ...valid, payload: new Uint8Array(4097) },
    ];

    for (const fields of rejected) {
      expect(() => encodeOpusRtpPacket(fields)).toThrow(RangeError);
    }
  });

  test("decodes a canonical packet", () => {
    expect(decodeRtpPacket(buildPacket({}))).toEqual({
      body: Uint8Array.of(0xaa, 0xbb, 0xcc),
      extensionWords: 0,
      hasMarker: false,
      hasPadding: false,
      payloadType: 120,
      prefix: Uint8Array.of(
        0x80, 0x78, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
      ),
      sequence: 0x0102,
      ssrc: 0x0708_090a,
      timestamp: 0x0304_0506,
      unencryptedPrefixBytes: 12,
    });
  });

  test("includes CSRCs and the extension preamble in the unencrypted prefix", () => {
    const decoded = decodeRtpPacket(
      buildPacket({ body: [1, 2, 3, 4, 5], csrcCount: 2, extensionWords: 1 }),
    );

    expect(decoded.unencryptedPrefixBytes).toBe(12 + 8 + 4);
    expect(decoded.prefix.byteLength).toBe(12 + 8 + 4);
    expect(decoded.extensionWords).toBe(1);
    expect(decoded.body).toEqual(Uint8Array.of(1, 2, 3, 4, 5));
  });

  test("reports marker and padding flags", () => {
    const marked = decodeRtpPacket(buildPacket({ secondByte: 0xf8 }));
    expect(marked.hasMarker).toBe(true);
    expect(marked.payloadType).toBe(120);

    const padded = decodeRtpPacket(buildPacket({ firstByte: 0xa0 }));
    expect(padded.hasPadding).toBe(true);
  });

  test("does not retain the caller's packet bytes", () => {
    const packet = buildPacket({ body: [9, 9, 9] });
    const decoded = decodeRtpPacket(packet);

    packet.fill(0);
    expect(decoded.body).toEqual(Uint8Array.of(9, 9, 9));
  });

  test("rejects malformed packets", () => {
    const truncatedExtension = buildPacket({ extensionWords: 1 }).subarray(
      0,
      14,
    );
    const bodyShorterThanExtension = buildPacket({
      body: [1, 2, 3],
      extensionWords: 1,
    });

    const rejected = [
      new Uint8Array(0),
      new Uint8Array(11),
      buildPacket({ firstByte: 0x00 }),
      buildPacket({ firstByte: 0x40 }),
      Uint8Array.from(truncatedExtension),
      bodyShorterThanExtension,
      buildPacket({ body: [], csrcCount: 1 }).subarray(0, 14),
    ];

    for (const packet of rejected) {
      expect(() => decodeRtpPacket(Uint8Array.from(packet))).toThrow(
        RangeError,
      );
    }
  });

  test("removes extension data and padding from decrypted bodies", () => {
    const cases = [
      [Uint8Array.of(0, 0, 0, 0, 0xaa, 0xbb), 1, false, Uint8Array.of(0xaa, 0xbb)],
      [Uint8Array.of(0xaa, 0xbb, 0, 0, 3), 0, true, Uint8Array.of(0xaa, 0xbb)],
      [Uint8Array.of(1, 2, 3, 4, 0xaa, 0, 2), 1, true, Uint8Array.of(0xaa)],
    ] as const;

    for (const [plaintext, extensionWords, hasPadding, expected] of cases) {
      expect(
        extractDecryptedRtpPayload(plaintext, {
          extensionWords,
          hasPadding,
        }),
      ).toEqual(expected);
    }
  });

  test("rejects malformed decrypted bodies", () => {
    const cases: readonly [Uint8Array, number, boolean][] = [
      [Uint8Array.of(1, 2, 3), 1, false],
      [Uint8Array.of(0, 0, 0, 0), 1, false],
      [Uint8Array.of(0xaa, 0), 0, true],
      [Uint8Array.of(0xaa, 9), 0, true],
      [Uint8Array.of(0xaa, 2), 0, true],
    ];

    for (const [plaintext, extensionWords, hasPadding] of cases) {
      expect(() =>
        extractDecryptedRtpPayload(plaintext, { extensionWords, hasPadding }),
      ).toThrow(RangeError);
    }
  });
});
