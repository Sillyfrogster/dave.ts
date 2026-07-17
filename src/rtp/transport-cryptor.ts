import { gcm } from "@noble/ciphers/aes.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";

import { DaveError } from "../errors.js";
import {
  decodeRtpPacket,
  encodeOpusRtpPacket,
  extractDecryptedRtpPayload,
  type OpusRtpPacketFields,
} from "./rtp-packet.js";

const SECRET_KEY_BYTES = 32;
const RTP_HEADER_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const NONCE_SUFFIX_BYTES = 4;
const GCM_NONCE_BYTES = 12;
const XCHACHA_NONCE_BYTES = 24;
const UINT32_MAX = 0xffff_ffff;

export type VoiceEncryptionMode =
  | "aead_aes256_gcm_rtpsize"
  | "aead_xchacha20_poly1305_rtpsize";

/** `secretKey` is copied and cleared when the cryptor closes. */
export interface VoiceRtpCryptorOptions {
  readonly mode: VoiceEncryptionMode;
  readonly secretKey: Uint8Array;
}

/** Failed decryptions return a typed drop. Successful payloads may still use DAVE. */
export type VoiceRtpDecryptResult =
  | {
      readonly ok: true;
      readonly payload: Uint8Array;
      readonly payloadType: number;
      readonly sequence: number;
      readonly ssrc: number;
      readonly timestamp: number;
    }
  | {
      readonly ok: false;
      readonly reason: "authentication_failed" | "closed" | "malformed_packet";
    };

/**
 * Owns transport encryption for one voice UDP connection. It fails closed
 * before nonce reuse. Callers own packet ordering and replay handling.
 */
export interface VoiceRtpCryptor {
  readonly mode: VoiceEncryptionMode;
  encryptRtpPacket(fields: OpusRtpPacketFields): Uint8Array;
  decryptRtpPacket(packet: Uint8Array): VoiceRtpDecryptResult;
  close(): void;
}

export function createVoiceRtpCryptor(
  options: VoiceRtpCryptorOptions,
): VoiceRtpCryptor {
  return createVoiceRtpCryptorWithInitialNonce(options, 0);
}

/** @internal Test seam for the otherwise unreachable counter-exhaustion case. */
export function createVoiceRtpCryptorWithInitialNonce(
  options: VoiceRtpCryptorOptions,
  initialNonce: number,
): VoiceRtpCryptor {
  const mode = options.mode;
  if (
    mode !== "aead_aes256_gcm_rtpsize" &&
    mode !== "aead_xchacha20_poly1305_rtpsize"
  ) {
    throw new RangeError("Voice encryption mode is unsupported");
  }

  if (
    !(options.secretKey instanceof Uint8Array) ||
    options.secretKey.byteLength !== SECRET_KEY_BYTES
  ) {
    throw new RangeError(
      `Voice transport secret key must contain ${SECRET_KEY_BYTES} bytes`,
    );
  }

  if (
    !Number.isSafeInteger(initialNonce) ||
    initialNonce < 0 ||
    initialNonce > UINT32_MAX
  ) {
    throw new RangeError(
      "Voice transport initial nonce must be an unsigned 32-bit integer",
    );
  }

  const secretKey = Uint8Array.from(options.secretKey);
  const nonceBytes =
    mode === "aead_aes256_gcm_rtpsize" ? GCM_NONCE_BYTES : XCHACHA_NONCE_BYTES;
  let closed = false;
  let nextNonce = initialNonce;

  function seal(
    nonce: Uint8Array,
    associatedData: Uint8Array,
  ): ReturnType<typeof gcm> {
    return mode === "aead_aes256_gcm_rtpsize"
      ? gcm(secretKey, nonce, associatedData)
      : xchacha20poly1305(secretKey, nonce, associatedData);
  }

  function nonceFromCounter(counter: number): Uint8Array {
    const nonce = new Uint8Array(nonceBytes);
    new DataView(nonce.buffer).setUint32(0, counter, false);
    return nonce;
  }

  return {
    mode,

    encryptRtpPacket(fields: OpusRtpPacketFields): Uint8Array {
      if (closed) {
        throw new DaveError("closed", "The voice RTP cryptor is closed");
      }

      if (nextNonce > UINT32_MAX) {
        throw new RangeError(
          "Voice transport nonce space is exhausted; rekey the connection",
        );
      }

      const framed = encodeOpusRtpPacket(fields);
      const header = framed.subarray(0, RTP_HEADER_BYTES);
      const counter = nextNonce;
      const ciphertext = seal(nonceFromCounter(counter), header).encrypt(
        framed.subarray(RTP_HEADER_BYTES),
      );

      const packet = new Uint8Array(
        RTP_HEADER_BYTES + ciphertext.byteLength + NONCE_SUFFIX_BYTES,
      );
      packet.set(header, 0);
      packet.set(ciphertext, RTP_HEADER_BYTES);
      new DataView(packet.buffer).setUint32(
        RTP_HEADER_BYTES + ciphertext.byteLength,
        counter,
        false,
      );

      nextNonce = counter + 1;
      return packet;
    },

    decryptRtpPacket(packet: Uint8Array): VoiceRtpDecryptResult {
      if (closed) {
        return { ok: false, reason: "closed" };
      }

      let decoded;
      try {
        decoded = decodeRtpPacket(packet);
      } catch {
        return { ok: false, reason: "malformed_packet" };
      }

      const minimumBodyBytes =
        NONCE_SUFFIX_BYTES + AUTH_TAG_BYTES + decoded.extensionWords * 4 + 1;
      if (decoded.body.byteLength < minimumBodyBytes) {
        return { ok: false, reason: "malformed_packet" };
      }

      const nonceOffset = decoded.body.byteLength - NONCE_SUFFIX_BYTES;
      const counter = new DataView(
        decoded.body.buffer,
        decoded.body.byteOffset + nonceOffset,
      ).getUint32(0, false);

      let plaintext;
      try {
        plaintext = seal(nonceFromCounter(counter), decoded.prefix).decrypt(
          decoded.body.subarray(0, nonceOffset),
        );
      } catch {
        return { ok: false, reason: "authentication_failed" };
      }

      let payload;
      try {
        payload = extractDecryptedRtpPayload(plaintext, decoded);
      } catch {
        return { ok: false, reason: "malformed_packet" };
      }

      return {
        ok: true,
        payload,
        payloadType: decoded.payloadType,
        sequence: decoded.sequence,
        ssrc: decoded.ssrc,
        timestamp: decoded.timestamp,
      };
    },

    close(): void {
      if (closed) {
        return;
      }

      closed = true;
      secretKey.fill(0);
    },
  };
}
