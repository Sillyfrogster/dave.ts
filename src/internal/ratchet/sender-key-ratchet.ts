import { DAVE_RATCHET } from "./constants.js";
import { MlsHashRatchet } from "./mls-hash-ratchet.js";

const NONCE_COUNTER_BITS = BigInt(DAVE_RATCHET.nonceCounterBits);
const SYNC_NONCE_MASK = (1n << BigInt(DAVE_RATCHET.syncNonceBits)) - 1n;

/**
 * The DAVE whitepaper requires the 32-bit wire nonce to wrap while generation
 * continues. MLS uint32 Generation exhaustion is undefined after 2^56 frames.
 * This implementation fails closed there.
 */
const MAX_LOGICAL_NONCE =
  (BigInt(DAVE_RATCHET.maxGeneration) << NONCE_COUNTER_BITS) |
  ((1n << NONCE_COUNTER_BITS) - 1n);

export interface SenderFrameKey {
  readonly generation: number;
  readonly key: Uint8Array;
  readonly syncNonce: number;
}

export function splitSenderNonce(logicalNonce: bigint): {
  readonly generation: number;
  readonly syncNonce: number;
} {
  if (logicalNonce < 1n || logicalNonce > MAX_LOGICAL_NONCE) {
    throw new RangeError("logicalNonce is outside DAVE's derivable generation range");
  }

  return {
    generation: Number(logicalNonce >> NONCE_COUNTER_BITS),
    syncNonce: Number(logicalNonce & SYNC_NONCE_MASK),
  };
}

/** Nonces are consumed even when an operation fails to prevent key reuse. */
export class SenderKeyRatchet {
  readonly #ratchet: MlsHashRatchet;
  #closed = false;
  #currentGeneration = 0;
  #logicalNonce = 0n;

  constructor(baseSecret: Uint8Array) {
    this.#ratchet = new MlsHashRatchet(baseSecret);
  }

  withNextKey<T>(operation: (material: SenderFrameKey) => T): T {
    if (this.#closed) {
      throw new Error("sender key ratchet is closed");
    }

    const logicalNonce = this.#logicalNonce + 1n;
    const nonce = splitSenderNonce(logicalNonce);

    this.#logicalNonce = logicalNonce;
    const previousGeneration = this.#currentGeneration;
    try {
      return this.#ratchet.withKey(nonce.generation, (key) =>
        operation({ ...nonce, key }),
      );
    } finally {
      if (nonce.generation > previousGeneration) {
        this.#ratchet.erase(previousGeneration);
        this.#currentGeneration = nonce.generation;
      }
    }
  }

  close(): void {
    if (this.#closed) {
      return;
    }

    this.#closed = true;
    this.#ratchet.close();
  }
}
