import { describe, expect, test } from "bun:test";

import { gcm } from "@noble/ciphers/aes.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";

import {
  createVoiceRtpCryptor,
  createVoiceRtpCryptorWithInitialNonce,
  type VoiceEncryptionMode,
} from "../../src/rtp/transport-cryptor.js";

const KEY = Uint8Array.from({ length: 32 }, (_, index) => index);
const OTHER_KEY = Uint8Array.from({ length: 32 }, () => 0xee);
const MODES: readonly VoiceEncryptionMode[] = [
  "aead_aes256_gcm_rtpsize",
  "aead_xchacha20_poly1305_rtpsize",
];

const FIELDS = {
  payload: Uint8Array.of(0xaa, 0xbb, 0xcc),
  sequence: 0x0102,
  ssrc: 0x0708_090a,
  timestamp: 0x0304_0506,
};

function gcmNonce(counter: number): Uint8Array {
  const nonce = new Uint8Array(12);
  new DataView(nonce.buffer).setUint32(0, counter, false);
  return nonce;
}

describe("Voice RTP transport cryptor", () => {
  test.each([...MODES])("round trips a packet in %s", (mode) => {
    const sender = createVoiceRtpCryptor({ mode, secretKey: KEY });
    const receiver = createVoiceRtpCryptor({ mode, secretKey: KEY });

    const result = receiver.decryptRtpPacket(sender.encryptRtpPacket(FIELDS));

    expect(result).toEqual({
      ok: true,
      payload: Uint8Array.of(0xaa, 0xbb, 0xcc),
      payloadType: 120,
      sequence: 0x0102,
      ssrc: 0x0708_090a,
      timestamp: 0x0304_0506,
    });
  });

  test("produces the documented packet layout with an appended nonce", () => {
    const cryptor = createVoiceRtpCryptor({
      mode: "aead_aes256_gcm_rtpsize",
      secretKey: KEY,
    });

    const first = cryptor.encryptRtpPacket(FIELDS);
    const second = cryptor.encryptRtpPacket(FIELDS);

    expect(first.byteLength).toBe(12 + 3 + 16 + 4);
    expect(Array.from(first.subarray(0, 12))).toEqual([
      0x80, 0x78, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    ]);
    expect(Array.from(first.subarray(-4))).toEqual([0, 0, 0, 0]);
    expect(Array.from(second.subarray(-4))).toEqual([0, 0, 0, 1]);
  });

  test("matches an independently constructed AES-256-GCM packet", () => {
    const cryptor = createVoiceRtpCryptorWithInitialNonce(
      {
        mode: "aead_aes256_gcm_rtpsize",
        secretKey: KEY,
      },
      5,
    );

    const packet = cryptor.encryptRtpPacket(FIELDS);

    const header = packet.slice(0, 12);
    const expectedCiphertext = gcm(KEY, gcmNonce(5), header).encrypt(
      FIELDS.payload,
    );

    expect(Array.from(packet.subarray(12, -4))).toEqual(
      Array.from(expectedCiphertext),
    );
    expect(Array.from(packet.subarray(-4))).toEqual([0, 0, 0, 5]);
  });

  test("decrypts a server-style packet with extension data and padding", () => {
    const prefix = Uint8Array.of(
      0xb0, 0x78,
      0x00, 0x07,
      0x00, 0x00, 0x00, 0x08,
      0x00, 0x00, 0x00, 0x09,
      0xbe, 0xde, 0x00, 0x01,
    );
    const plaintext = Uint8Array.of(1, 2, 3, 4, 0xaa, 0xbb, 0x00, 0x00, 0x03);
    const nonce = new Uint8Array(24);
    new DataView(nonce.buffer).setUint32(0, 9, false);
    const ciphertext = xchacha20poly1305(KEY, nonce, prefix).encrypt(plaintext);

    const packet = Uint8Array.from([
      ...prefix,
      ...ciphertext,
      0, 0, 0, 9,
    ]);

    const cryptor = createVoiceRtpCryptor({
      mode: "aead_xchacha20_poly1305_rtpsize",
      secretKey: KEY,
    });
    const result = cryptor.decryptRtpPacket(packet);

    expect(result).toEqual({
      ok: true,
      payload: Uint8Array.of(0xaa, 0xbb),
      payloadType: 120,
      sequence: 7,
      ssrc: 9,
      timestamp: 8,
    });
  });

  test.each([...MODES])("rejects tampered packets in %s", (mode) => {
    const sender = createVoiceRtpCryptor({ mode, secretKey: KEY });
    const receiver = createVoiceRtpCryptor({ mode, secretKey: KEY });
    const wrongKey = createVoiceRtpCryptor({ mode, secretKey: OTHER_KEY });

    const tamperedHeader = sender.encryptRtpPacket(FIELDS);
    tamperedHeader[2]! ^= 0x01;
    const tamperedCiphertext = sender.encryptRtpPacket(FIELDS);
    tamperedCiphertext[13]! ^= 0x01;
    const tamperedNonce = sender.encryptRtpPacket(FIELDS);
    tamperedNonce[tamperedNonce.byteLength - 1]! ^= 0x01;

    for (const packet of [tamperedHeader, tamperedCiphertext, tamperedNonce]) {
      expect(receiver.decryptRtpPacket(packet)).toEqual({
        ok: false,
        reason: "authentication_failed",
      });
    }

    expect(wrongKey.decryptRtpPacket(sender.encryptRtpPacket(FIELDS))).toEqual({
      ok: false,
      reason: "authentication_failed",
    });
  });

  test("reports malformed packets as a typed drop", () => {
    const cryptor = createVoiceRtpCryptor({
      mode: "aead_aes256_gcm_rtpsize",
      secretKey: KEY,
    });

    const tooShortBody = Uint8Array.from([
      0x80, 0x78, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
      ...new Uint8Array(20),
    ]);

    for (const packet of [
      new Uint8Array(0),
      new Uint8Array(5),
      Uint8Array.from({ length: 40 }, () => 0x11),
      tooShortBody,
    ]) {
      expect(cryptor.decryptRtpPacket(packet)).toEqual({
        ok: false,
        reason: "malformed_packet",
      });
    }
  });

  test("fails closed when the nonce space is exhausted", () => {
    const cryptor = createVoiceRtpCryptorWithInitialNonce(
      {
        mode: "aead_aes256_gcm_rtpsize",
        secretKey: KEY,
      },
      0xffff_ffff,
    );

    expect(cryptor.encryptRtpPacket(FIELDS).byteLength).toBe(12 + 3 + 16 + 4);
    expect(() => cryptor.encryptRtpPacket(FIELDS)).toThrow(RangeError);
  });

  test("rejects invalid construction options", () => {
    const valid = {
      mode: "aead_aes256_gcm_rtpsize",
      secretKey: KEY,
    } as const;

    const rejected = [
      { ...valid, secretKey: new Uint8Array(31) },
      { ...valid, secretKey: new Uint8Array(33) },
      { ...valid, mode: "xsalsa20_poly1305" as VoiceEncryptionMode },
    ];

    for (const options of rejected) {
      expect(() => createVoiceRtpCryptor(options)).toThrow(RangeError);
    }
  });

  test("closes idempotently and rejects further work", () => {
    const cryptor = createVoiceRtpCryptor({
      mode: "aead_aes256_gcm_rtpsize",
      secretKey: KEY,
    });
    const packet = cryptor.encryptRtpPacket(FIELDS);

    cryptor.close();
    cryptor.close();

    expect(() => cryptor.encryptRtpPacket(FIELDS)).toThrow(
      "The voice RTP cryptor is closed",
    );
    expect(cryptor.decryptRtpPacket(packet)).toEqual({
      ok: false,
      reason: "closed",
    });
  });

  test("does not retain the caller's secret key bytes", () => {
    const key = Uint8Array.from(KEY);
    const sender = createVoiceRtpCryptor({
      mode: "aead_aes256_gcm_rtpsize",
      secretKey: key,
    });

    key.fill(0);
    const packet = sender.encryptRtpPacket(FIELDS);

    const receiver = createVoiceRtpCryptor({
      mode: "aead_aes256_gcm_rtpsize",
      secretKey: KEY,
    });
    expect(receiver.decryptRtpPacket(packet).ok).toBe(true);
  });
});
