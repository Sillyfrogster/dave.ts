import { createHmac } from "node:crypto";

import { DAVE_RATCHET } from "./constants.js";

const MLS_LABEL_PREFIX = new TextEncoder().encode("MLS 1.0 ");
const EMPTY_BYTES: Uint8Array = new Uint8Array();

export function deriveTreeSecret(
  secret: Uint8Array,
  label: "key" | "nonce" | "secret" | string,
  generation: number,
  length: number,
): Uint8Array {
  assertGeneration(generation);

  if (!Number.isInteger(length) || length < 1 || length > 0xffff) {
    throw new RangeError("length must be an integer between 1 and 65535");
  }

  if (secret.byteLength === 0) {
    throw new RangeError("secret must not be empty");
  }

  const labelBytes = new TextEncoder().encode(label);
  const completeLabel = new Uint8Array(MLS_LABEL_PREFIX.byteLength + labelBytes.byteLength);
  completeLabel.set(MLS_LABEL_PREFIX);
  completeLabel.set(labelBytes, MLS_LABEL_PREFIX.byteLength);

  const generationContext = new Uint8Array(4);
  new DataView(generationContext.buffer).setUint32(0, generation);
  const info = encodeKdfLabel(length, completeLabel, generationContext);

  try {
    return hkdfExpandSha256(secret, info, length);
  } finally {
    generationContext.fill(0);
  }
}

/** Owns DAVE's MLS-compatible forward hash ratchet and its cached generation keys. */
export class MlsHashRatchet {
  readonly #keys = new Map<number, Uint8Array>();
  #closed = false;
  #nextGeneration = 0;
  #nextSecret: Uint8Array;

  constructor(baseSecret: Uint8Array) {
    if (baseSecret.byteLength !== DAVE_RATCHET.baseSecretBytes) {
      throw new RangeError(
        `baseSecret must contain exactly ${DAVE_RATCHET.baseSecretBytes} bytes`,
      );
    }

    this.#nextSecret = Uint8Array.from(baseSecret);
  }

  withKey<T>(generation: number, operation: (key: Uint8Array) => T): T {
    this.#assertOpen();
    assertGeneration(generation);
    this.#deriveThrough(generation);

    const ownedKey = this.#keys.get(generation);
    if (ownedKey === undefined) {
      throw new RangeError(`generation ${generation} is no longer available`);
    }

    const temporaryKey = Uint8Array.from(ownedKey);
    try {
      return operation(temporaryKey);
    } finally {
      temporaryKey.fill(0);
    }
  }

  hasKey(generation: number): boolean {
    return this.#keys.has(generation);
  }

  erase(generation: number): void {
    const key = this.#keys.get(generation);
    if (key === undefined) {
      return;
    }

    key.fill(0);
    this.#keys.delete(generation);
  }

  close(): void {
    if (this.#closed) {
      return;
    }

    this.#closed = true;
    this.#nextSecret.fill(0);
    for (const key of this.#keys.values()) {
      key.fill(0);
    }
    this.#keys.clear();
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new Error("key ratchet is closed");
    }
  }

  #deriveThrough(targetGeneration: number): void {
    if (targetGeneration < this.#nextGeneration) {
      return;
    }

    while (this.#nextGeneration <= targetGeneration) {
      const generation = this.#nextGeneration;
      const currentSecret = this.#nextSecret;
      let key = EMPTY_BYTES;
      let nonce = EMPTY_BYTES;
      let nextSecret = EMPTY_BYTES;

      try {
        key = deriveTreeSecret(currentSecret, "key", generation, DAVE_RATCHET.keyBytes);
        nonce = deriveTreeSecret(
          currentSecret,
          "nonce",
          generation,
          DAVE_RATCHET.nonceBytes,
        );
        nextSecret = deriveTreeSecret(
          currentSecret,
          "secret",
          generation,
          DAVE_RATCHET.secretBytes,
        );

        this.#keys.set(generation, key);
        this.#nextSecret = nextSecret;
        this.#nextGeneration = generation + 1;
        key = EMPTY_BYTES;
        nextSecret = EMPTY_BYTES;
      } finally {
        currentSecret.fill(0);
        key.fill(0);
        nonce.fill(0);
        nextSecret.fill(0);
      }
    }
  }
}

function encodeKdfLabel(
  length: number,
  label: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  const encodedLabel = encodeVariableVector(label);
  const encodedContext = encodeVariableVector(context);
  const output = new Uint8Array(2 + encodedLabel.byteLength + encodedContext.byteLength);
  new DataView(output.buffer).setUint16(0, length);
  output.set(encodedLabel, 2);
  output.set(encodedContext, 2 + encodedLabel.byteLength);
  return output;
}

function encodeVariableVector(value: Uint8Array): Uint8Array {
  if (value.byteLength >= 64) {
    throw new RangeError("MLS vector exceeds the supported one-byte length encoding");
  }

  const output = new Uint8Array(value.byteLength + 1);
  output[0] = value.byteLength;
  output.set(value, 1);
  return output;
}

function hkdfExpandSha256(
  pseudorandomKey: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const hashLength = DAVE_RATCHET.secretBytes;
  const iterations = Math.ceil(length / hashLength);
  if (iterations > 0xff) {
    throw new RangeError("HKDF output length is too large");
  }

  const output = new Uint8Array(length);
  let previous = EMPTY_BYTES;
  let offset = 0;
  let completed = false;

  try {
    for (let counter = 1; counter <= iterations; counter += 1) {
      const digest = createHmac("sha256", pseudorandomKey)
        .update(previous)
        .update(info)
        .update(Uint8Array.of(counter))
        .digest();
      const block = Uint8Array.from(digest);
      digest.fill(0);

      previous.fill(0);
      previous = block;

      const remaining = length - offset;
      const copied = Math.min(remaining, block.byteLength);
      output.set(block.subarray(0, copied), offset);
      offset += copied;
    }

    completed = true;
    return output;
  } finally {
    previous.fill(0);
    if (!completed) {
      output.fill(0);
    }
  }
}

function assertGeneration(generation: number): void {
  if (
    !Number.isInteger(generation) ||
    generation < 0 ||
    generation > DAVE_RATCHET.maxGeneration
  ) {
    throw new RangeError("generation must be an unsigned 32-bit integer");
  }
}
