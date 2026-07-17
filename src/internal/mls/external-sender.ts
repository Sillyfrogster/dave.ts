import { timingSafeEqual } from "node:crypto";

import { p256 } from "@noble/curves/nist.js";

import {
  decodeMlsVector,
  encodeMlsVector,
} from "../binary/mls-vector.js";

const BASIC_CREDENTIAL_TYPE = 1;
const P256_UNCOMPRESSED_POINT_BYTES = 65;
const P256_UNCOMPRESSED_POINT_PREFIX = 0x04;

/** Limits remote identity data before allocation. */
const DAVE_EXTERNAL_SENDER_IDENTITY_MAX_BYTES = 4096;
const DAVE_EXTERNAL_SENDER_MAX_BYTES =
  2 +
  P256_UNCOMPRESSED_POINT_BYTES +
  2 +
  2 +
  DAVE_EXTERNAL_SENDER_IDENTITY_MAX_BYTES;

export interface DaveExternalSender {
  readonly credentialIdentity: Uint8Array;
  readonly signaturePublicKey: Uint8Array;
}

interface DecodedDaveExternalSender {
  readonly bytesRead: number;
  readonly sender: DaveExternalSender;
}

export function encodeDaveExternalSender(
  sender: DaveExternalSender,
): Uint8Array {
  validateDaveExternalSender(sender);
  const snapshot = {
    credentialIdentity: snapshotBytes(
      sender.credentialIdentity,
      sender.credentialIdentity.byteLength,
    ),
    signaturePublicKey: snapshotBytes(
      sender.signaturePublicKey,
      sender.signaturePublicKey.byteLength,
    ),
  };
  validateDaveExternalSender(snapshot);

  const encodedKey = encodeMlsVector(snapshot.signaturePublicKey);
  const encodedIdentity = encodeMlsVector(snapshot.credentialIdentity);
  const output = new Uint8Array(
    encodedKey.byteLength + 2 + encodedIdentity.byteLength,
  );

  output.set(encodedKey);
  new DataView(output.buffer).setUint16(
    encodedKey.byteLength,
    BASIC_CREDENTIAL_TYPE,
  );
  output.set(encodedIdentity, encodedKey.byteLength + 2);
  return output;
}

/**
 * Decodes one complete bare opcode-25 ExternalSender and rejects suffix data.
 * Returned bytes are owned copies and cannot be mutated through the input.
 */
export function decodeDaveExternalSender(
  input: Uint8Array,
): DaveExternalSender {
  const byteLength = input.byteLength;
  if (byteLength > DAVE_EXTERNAL_SENDER_MAX_BYTES) {
    throw new RangeError("DAVE ExternalSender exceeds the configured byte limit");
  }

  const snapshot = snapshotBytes(input, byteLength);
  const decoded = decodeDaveExternalSenderAt(snapshot, 0, snapshot.byteLength);
  if (decoded.bytesRead !== snapshot.byteLength) {
    throw new RangeError("DAVE ExternalSender has trailing data");
  }

  return decoded.sender;
}

export function encodeDaveExternalSendersExtension(
  sender: DaveExternalSender,
): Uint8Array {
  return encodeMlsVector(encodeDaveExternalSender(sender));
}

/**
 * Decodes DAVE's complete external_senders extension data.
 *
 * DAVE v1 requires exactly one vector element. Empty vectors, additional
 * senders, non-canonical lengths, and trailing bytes are all rejected.
 */
export function decodeDaveExternalSendersExtension(
  input: Uint8Array,
): DaveExternalSender {
  const byteLength = input.byteLength;
  if (byteLength > DAVE_EXTERNAL_SENDER_MAX_BYTES + 4) {
    throw new RangeError(
      "DAVE external_senders extension exceeds the configured byte limit",
    );
  }

  const snapshot = snapshotBytes(input, byteLength);
  const vector = decodeMlsVector(
    snapshot,
    DAVE_EXTERNAL_SENDER_MAX_BYTES,
    0,
    snapshot.byteLength,
  );

  if (vector.bytesRead !== snapshot.byteLength) {
    throw new RangeError("DAVE external_senders extension has trailing data");
  }

  const decoded = decodeDaveExternalSenderAt(
    vector.value,
    0,
    vector.value.byteLength,
  );
  if (decoded.bytesRead !== vector.value.byteLength) {
    throw new RangeError("DAVE ExternalSender has trailing data");
  }

  return decoded.sender;
}

export function daveExternalSendersEqual(
  first: DaveExternalSender,
  second: DaveExternalSender,
): boolean {
  return (
    equalBytes(first.signaturePublicKey, second.signaturePublicKey) &&
    equalBytes(first.credentialIdentity, second.credentialIdentity)
  );
}

function decodeDaveExternalSenderAt(
  input: Uint8Array,
  offset: number,
  end: number,
): DecodedDaveExternalSender {
  const encodedKey = decodeMlsVector(
    input,
    P256_UNCOMPRESSED_POINT_BYTES,
    offset,
    end,
  );
  if (encodedKey.value.byteLength !== P256_UNCOMPRESSED_POINT_BYTES) {
    throw new RangeError(
      "DAVE ExternalSender must use an uncompressed P-256 key",
    );
  }

  let cursor = offset + encodedKey.bytesRead;
  if (end - cursor < 2) {
    throw new RangeError("DAVE ExternalSender credential type is truncated");
  }

  const credentialType = new DataView(
    input.buffer,
    input.byteOffset + cursor,
    2,
  ).getUint16(0);
  cursor += 2;
  if (credentialType !== BASIC_CREDENTIAL_TYPE) {
    throw new RangeError("DAVE ExternalSender credential must be basic");
  }

  const encodedIdentity = decodeMlsVector(
    input,
    DAVE_EXTERNAL_SENDER_IDENTITY_MAX_BYTES,
    cursor,
    end,
  );
  cursor += encodedIdentity.bytesRead;

  const sender = {
    credentialIdentity: Uint8Array.from(encodedIdentity.value),
    signaturePublicKey: Uint8Array.from(encodedKey.value),
  };
  validateDaveExternalSender(sender);

  return {
    bytesRead: cursor - offset,
    sender,
  };
}

function validateDaveExternalSender(sender: DaveExternalSender): void {
  if (!(sender.credentialIdentity instanceof Uint8Array)) {
    throw new RangeError("DAVE ExternalSender identity must be bytes");
  }

  if (!(sender.signaturePublicKey instanceof Uint8Array)) {
    throw new RangeError("DAVE ExternalSender signature key must be bytes");
  }

  if (
    sender.credentialIdentity.byteLength >
    DAVE_EXTERNAL_SENDER_IDENTITY_MAX_BYTES
  ) {
    throw new RangeError("DAVE ExternalSender identity exceeds the byte limit");
  }

  const publicKey = sender.signaturePublicKey;
  if (
    publicKey.byteLength !== P256_UNCOMPRESSED_POINT_BYTES ||
    publicKey[0] !== P256_UNCOMPRESSED_POINT_PREFIX
  ) {
    throw new RangeError(
      "DAVE ExternalSender must use an uncompressed P-256 key",
    );
  }

  try {
    p256.Point.fromBytes(publicKey).assertValidity();
  } catch {
    throw new RangeError("DAVE ExternalSender P-256 key is invalid");
  }
}

function equalBytes(first: Uint8Array, second: Uint8Array): boolean {
  return (
    first.byteLength === second.byteLength && timingSafeEqual(first, second)
  );
}

function snapshotBytes(input: Uint8Array, byteLength: number): Uint8Array {
  const snapshot = new Uint8Array(byteLength);
  snapshot.set(input.subarray(0, byteLength));
  return snapshot;
}
