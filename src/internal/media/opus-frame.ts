import { createCipheriv, createDecipheriv } from "node:crypto";

import {
  decodeUleb128,
  encodeUleb128,
} from "../binary/uleb128.js";

const AES_128_KEY_BYTES = 16;
const AES_GCM_NONCE_BYTES = 12;
const AES_GCM_SYNC_NONCE_OFFSET = 8;
const AES_GCM_TAG_BYTES = 8;
const SUPPLEMENTAL_SIZE_BYTES = 1;
const MAGIC_MARKER_BYTES = 2;
const FIXED_SUPPLEMENTAL_BYTES =
  AES_GCM_TAG_BYTES + SUPPLEMENTAL_SIZE_BYTES + MAGIC_MARKER_BYTES;
const MINIMUM_ENCRYPTED_FRAME_BYTES = FIXED_SUPPLEMENTAL_BYTES + 1;
const MAGIC_MARKER = 0xfa;
const UINT32_MAX = 0xffff_ffff;
const OPUS_SILENCE_PACKET = Uint8Array.of(0xf8, 0xff, 0xfe);
const EMPTY_ADDITIONAL_DATA = new Uint8Array();

export type OpusFrameDropReason =
  | "authentication_failed"
  | "malformed_frame";

export type ProtectOpusFrameResult =
  | {
      readonly frame: Uint8Array;
      readonly nonce: number;
      readonly protection: "encrypted";
    }
  | {
      readonly frame: Uint8Array;
      readonly protection: "passthrough";
    };

export type UnprotectOpusFrameResult =
  | {
      readonly frame: Uint8Array;
      readonly nonce: number;
      readonly ok: true;
      readonly protection: "encrypted";
    }
  | {
      readonly frame: Uint8Array;
      readonly ok: true;
      readonly protection: "passthrough";
    }
  | {
      readonly action: "drop";
      readonly ok: false;
      readonly reason: OpusFrameDropReason;
    };

interface ParsedEncryptedOpusFrame {
  readonly ciphertext: Uint8Array;
  readonly nonce: number;
  readonly tag: Uint8Array;
}

export function isOpusSilencePacket(frame: Uint8Array): boolean {
  return (
    frame.length === OPUS_SILENCE_PACKET.length &&
    frame[0] === OPUS_SILENCE_PACKET[0] &&
    frame[1] === OPUS_SILENCE_PACKET[1] &&
    frame[2] === OPUS_SILENCE_PACKET[2]
  );
}

export function readEncryptedOpusNonce(
  frame: Uint8Array,
): number | undefined {
  return parseEncryptedOpusFrame(frame)?.nonce;
}

export function protectOpusFrame(
  key: Uint8Array,
  nonce: number,
  frame: Uint8Array,
): ProtectOpusFrameResult {
  validateKey(key);
  validateNonce(nonce);

  if (isOpusSilencePacket(frame)) {
    return {
      frame: frame.slice(),
      protection: "passthrough",
    };
  }

  const encodedNonce = encodeUleb128(nonce);
  const initializationVector = expandNonce(nonce);
  const cipher = createCipheriv("aes-128-gcm", key, initializationVector, {
    authTagLength: AES_GCM_TAG_BYTES,
  });
  cipher.setAAD(EMPTY_ADDITIONAL_DATA, {
    plaintextLength: frame.length,
  });

  const ciphertext = joinBytes(cipher.update(frame), cipher.final());
  const tag = cipher.getAuthTag();
  const supplementalSize = FIXED_SUPPLEMENTAL_BYTES + encodedNonce.length;
  const protectedFrame = new Uint8Array(ciphertext.length + supplementalSize);

  let offset = 0;
  protectedFrame.set(ciphertext, offset);
  offset += ciphertext.length;
  protectedFrame.set(tag, offset);
  offset += tag.length;
  protectedFrame.set(encodedNonce, offset);
  offset += encodedNonce.length;
  protectedFrame[offset] = supplementalSize;
  protectedFrame[offset + 1] = MAGIC_MARKER;
  protectedFrame[offset + 2] = MAGIC_MARKER;

  return {
    frame: protectedFrame,
    nonce,
    protection: "encrypted",
  };
}

export function unprotectOpusFrame(
  key: Uint8Array,
  frame: Uint8Array,
): UnprotectOpusFrameResult {
  validateKey(key);

  if (isOpusSilencePacket(frame)) {
    return {
      frame: frame.slice(),
      ok: true,
      protection: "passthrough",
    };
  }

  const parsed = parseEncryptedOpusFrame(frame);
  if (parsed === undefined) {
    return {
      action: "drop",
      ok: false,
      reason: "malformed_frame",
    };
  }

  try {
    const decipher = createDecipheriv(
      "aes-128-gcm",
      key,
      expandNonce(parsed.nonce),
      { authTagLength: AES_GCM_TAG_BYTES },
    );
    decipher.setAuthTag(parsed.tag);
    decipher.setAAD(EMPTY_ADDITIONAL_DATA, {
      plaintextLength: parsed.ciphertext.length,
    });

    return {
      frame: joinBytes(
        decipher.update(parsed.ciphertext),
        decipher.final(),
      ),
      nonce: parsed.nonce,
      ok: true,
      protection: "encrypted",
    };
  } catch {
    return {
      action: "drop",
      ok: false,
      reason: "authentication_failed",
    };
  }
}

function parseEncryptedOpusFrame(
  frame: Uint8Array,
): ParsedEncryptedOpusFrame | undefined {
  if (frame.length < MINIMUM_ENCRYPTED_FRAME_BYTES) {
    return undefined;
  }

  const supplementalSizeOffset = frame.length - MAGIC_MARKER_BYTES - 1;
  if (
    frame[supplementalSizeOffset + 1] !== MAGIC_MARKER ||
    frame[supplementalSizeOffset + 2] !== MAGIC_MARKER
  ) {
    return undefined;
  }

  const supplementalSize = frame[supplementalSizeOffset]!;
  if (
    supplementalSize < MINIMUM_ENCRYPTED_FRAME_BYTES ||
    supplementalSize > frame.length
  ) {
    return undefined;
  }

  const supplementalOffset = frame.length - supplementalSize;
  const nonceOffset = supplementalOffset + AES_GCM_TAG_BYTES;
  if (nonceOffset >= supplementalSizeOffset) {
    return undefined;
  }

  try {
    const decodedNonce = decodeUleb128(
      frame,
      nonceOffset,
      supplementalSizeOffset,
    );
    const encodedNonceBytes = supplementalSizeOffset - nonceOffset;

    if (
      decodedNonce.bytesRead !== encodedNonceBytes ||
      supplementalSize !== FIXED_SUPPLEMENTAL_BYTES + encodedNonceBytes
    ) {
      return undefined;
    }

    return {
      ciphertext: frame.subarray(0, supplementalOffset),
      nonce: decodedNonce.value,
      tag: frame.subarray(nonceOffset - AES_GCM_TAG_BYTES, nonceOffset),
    };
  } catch {
    return undefined;
  }
}

function expandNonce(nonce: number): Uint8Array {
  const expanded = new Uint8Array(AES_GCM_NONCE_BYTES);
  expanded[AES_GCM_SYNC_NONCE_OFFSET] = nonce & 0xff;
  expanded[AES_GCM_SYNC_NONCE_OFFSET + 1] = (nonce >>> 8) & 0xff;
  expanded[AES_GCM_SYNC_NONCE_OFFSET + 2] = (nonce >>> 16) & 0xff;
  expanded[AES_GCM_SYNC_NONCE_OFFSET + 3] = (nonce >>> 24) & 0xff;
  return expanded;
}

function joinBytes(first: Uint8Array, second: Uint8Array): Uint8Array {
  const joined = new Uint8Array(first.length + second.length);
  joined.set(first);
  joined.set(second, first.length);
  return joined;
}

function validateKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.length !== AES_128_KEY_BYTES) {
    throw new RangeError("DAVE media keys must contain exactly 16 bytes");
  }
}

function validateNonce(nonce: number): void {
  if (!Number.isInteger(nonce) || nonce < 0 || nonce > UINT32_MAX) {
    throw new RangeError("DAVE media nonces must be unsigned 32-bit integers");
  }
}
