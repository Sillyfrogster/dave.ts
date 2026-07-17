import { describe, expect, test } from "bun:test";

import {
  decodeIpDiscoveryResponse,
  encodeIpDiscoveryRequest,
} from "../../src/udp/ip-discovery.js";

const PACKET_BYTES = 74;
const RESPONSE_TYPE = 0x2;
const PAYLOAD_LENGTH = 70;

function buildResponse(options: {
  readonly address?: string;
  readonly addressBytes?: Uint8Array;
  readonly length?: number;
  readonly packetBytes?: number;
  readonly port?: number;
  readonly ssrc?: number;
  readonly type?: number;
}): Uint8Array {
  const packet = new Uint8Array(options.packetBytes ?? PACKET_BYTES);
  const view = new DataView(packet.buffer);
  view.setUint16(0, options.type ?? RESPONSE_TYPE, false);
  view.setUint16(2, options.length ?? PAYLOAD_LENGTH, false);
  view.setUint32(4, options.ssrc ?? 1, false);

  const addressBytes =
    options.addressBytes ??
    new TextEncoder().encode(options.address ?? "203.0.113.5");
  packet.set(addressBytes, 8);

  if (packet.byteLength >= PACKET_BYTES) {
    view.setUint16(72, options.port ?? 50_000, false);
  }

  return packet;
}

describe("UDP IP discovery codec", () => {
  test("encodes a 74-byte big-endian request", () => {
    const request = encodeIpDiscoveryRequest(0x01_02_03_04);

    expect(request.byteLength).toBe(PACKET_BYTES);
    expect(Array.from(request.subarray(0, 8))).toEqual([
      0x00, 0x01, 0x00, 0x46, 0x01, 0x02, 0x03, 0x04,
    ]);
    expect(request.subarray(8).every((byte) => byte === 0)).toBe(true);
  });

  test("encodes the full unsigned 32-bit SSRC range", () => {
    const request = encodeIpDiscoveryRequest(0xffff_ffff);

    expect(Array.from(request.subarray(4, 8))).toEqual([
      0xff, 0xff, 0xff, 0xff,
    ]);
  });

  test("rejects out-of-range request SSRC values", () => {
    for (const ssrc of [-1, 1.5, 0x1_0000_0000, Number.NaN]) {
      expect(() => encodeIpDiscoveryRequest(ssrc)).toThrow(RangeError);
    }
  });

  test("decodes a response into address, port, and SSRC", () => {
    const response = buildResponse({
      address: "203.0.113.5",
      port: 50_000,
      ssrc: 0x01_02_03_04,
    });

    expect(decodeIpDiscoveryResponse(response)).toEqual({
      address: "203.0.113.5",
      port: 50_000,
      ssrc: 0x01_02_03_04,
    });
  });

  test("decodes a maximum-length address", () => {
    const address = "a".repeat(63);
    const response = buildResponse({ address });

    expect(decodeIpDiscoveryResponse(response).address).toBe(address);
  });

  test("rejects packets that are not exactly 74 bytes", () => {
    for (const packetBytes of [0, 8, 73, 75]) {
      expect(() =>
        decodeIpDiscoveryResponse(buildResponse({ packetBytes })),
      ).toThrow(RangeError);
    }
  });

  test("rejects a looped-back request type", () => {
    expect(() =>
      decodeIpDiscoveryResponse(buildResponse({ type: 0x1 })),
    ).toThrow(RangeError);
  });

  test("rejects an unexpected length field", () => {
    expect(() =>
      decodeIpDiscoveryResponse(buildResponse({ length: 69 })),
    ).toThrow(RangeError);
  });

  test("rejects malformed address fields", () => {
    const unterminated = new Uint8Array(64).fill(0x61);
    const nonAscii = Uint8Array.of(0xff, 0x00);
    const embeddedGarbage = Uint8Array.of(0x61, 0x00, 0x61);

    for (const addressBytes of [
      new Uint8Array(0),
      unterminated,
      nonAscii,
      embeddedGarbage,
    ]) {
      expect(() =>
        decodeIpDiscoveryResponse(buildResponse({ addressBytes })),
      ).toThrow(RangeError);
    }
  });

  test("rejects a zero port", () => {
    expect(() =>
      decodeIpDiscoveryResponse(buildResponse({ port: 0 })),
    ).toThrow(RangeError);
  });
});
