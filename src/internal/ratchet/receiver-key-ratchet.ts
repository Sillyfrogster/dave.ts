import type { Clock } from "../time/clock.js";
import { DAVE_RATCHET } from "./constants.js";
import { MlsHashRatchet } from "./mls-hash-ratchet.js";

const NONCE_COUNTER_BITS = BigInt(DAVE_RATCHET.nonceCounterBits);
const NONCE_COUNTER_MASK = (1n << NONCE_COUNTER_BITS) - 1n;
const GENERATION_WRAP = 1 << DAVE_RATCHET.generationBits;

export type KeyAuthentication<T> =
  | { readonly authenticated: false }
  | { readonly authenticated: true; readonly value: T };

export type ReceiveKeyFailure =
  | "authentication_failed"
  | "generation_too_far"
  | "replayed";

export type ReceiveKeyResult<T> =
  | { readonly ok: false; readonly reason: ReceiveKeyFailure }
  | { readonly ok: true; readonly value: T };

export function unwrapGeneration(oldestGeneration: number, wireGeneration: number): number {
  if (!Number.isInteger(oldestGeneration) || oldestGeneration < 0) {
    throw new RangeError("oldestGeneration must be a non-negative integer");
  }
  if (!Number.isInteger(wireGeneration) || wireGeneration < 0 || wireGeneration >= GENERATION_WRAP) {
    throw new RangeError("wireGeneration must be an unsigned 8-bit integer");
  }

  const remainder = oldestGeneration % GENERATION_WRAP;
  const cycle = Math.floor(oldestGeneration / GENERATION_WRAP) +
    (wireGeneration < remainder ? 1 : 0);
  const generation = cycle * GENERATION_WRAP + wireGeneration;

  if (generation > DAVE_RATCHET.maxGeneration) {
    throw new RangeError("DAVE generation exceeds the MLS uint32 encoding");
  }

  return generation;
}

/** Owns receiver key retention and commits replay state only after authentication. */
export class ReceiverKeyRatchet {
  readonly #clock: Clock;
  readonly #expirations = new Map<number, number>();
  readonly #missingNonces = new Set<bigint>();
  readonly #pendingNonces = new Set<bigint>();
  readonly #ratchet: MlsHashRatchet;
  readonly #ratchetCreatedAt: number;
  #closed = false;
  #newestGeneration = 0;
  #newestProcessedNonce: bigint | undefined;
  #oldestGeneration = 0;

  constructor(baseSecret: Uint8Array, clock: Clock) {
    this.#clock = clock;
    this.#ratchet = new MlsHashRatchet(baseSecret);
    this.#ratchetCreatedAt = clock.now();
  }

  attempt<T>(
    syncNonce: number,
    authenticate: (key: Uint8Array) => KeyAuthentication<T>,
  ): ReceiveKeyResult<T> {
    this.#assertOpen();
    assertSyncNonce(syncNonce);
    this.#cleanupExpiredKeys();

    const wireGeneration = syncNonce >>> DAVE_RATCHET.nonceCounterBits;
    const generation = unwrapGeneration(this.#oldestGeneration, wireGeneration);
    if (generation > this.#newestGeneration + DAVE_RATCHET.maxFutureGenerationGap) {
      return { ok: false, reason: "generation_too_far" };
    }
    if (generation > this.#maxPlausibleGeneration()) {
      return { ok: false, reason: "generation_too_far" };
    }

    const bigNonce = toBigNonce(generation, syncNonce);
    if (!this.#canAttempt(bigNonce)) {
      return { ok: false, reason: "replayed" };
    }

    this.#pendingNonces.add(bigNonce);
    let authentication: KeyAuthentication<T>;
    try {
      authentication = this.#ratchet.withKey(generation, authenticate);
    } finally {
      this.#pendingNonces.delete(bigNonce);
    }

    if (!authentication.authenticated) {
      return { ok: false, reason: "authentication_failed" };
    }

    this.#commitNonce(bigNonce);
    this.#commitGeneration(generation);
    return { ok: true, value: authentication.value };
  }

  close(): void {
    if (this.#closed) {
      return;
    }

    this.#closed = true;
    this.#ratchet.close();
    this.#expirations.clear();
    this.#missingNonces.clear();
    this.#pendingNonces.clear();
    this.#newestProcessedNonce = undefined;
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new Error("receiver key ratchet is closed");
    }
  }

  #canAttempt(bigNonce: bigint): boolean {
    if (this.#pendingNonces.has(bigNonce)) {
      return false;
    }

    if (this.#newestProcessedNonce === undefined) {
      return true;
    }

    return bigNonce > this.#newestProcessedNonce || this.#missingNonces.has(bigNonce);
  }

  #commitNonce(bigNonce: bigint): void {
    if (this.#newestProcessedNonce === undefined) {
      this.#newestProcessedNonce = bigNonce;
      return;
    }

    if (bigNonce > this.#newestProcessedNonce) {
      const availableGap = bigNonce - this.#newestProcessedNonce - 1n;
      const missingCount = Number(
        availableGap > BigInt(DAVE_RATCHET.maxMissingNonces)
          ? BigInt(DAVE_RATCHET.maxMissingNonces)
          : availableGap,
      );

      while (
        this.#missingNonces.size + missingCount >
        DAVE_RATCHET.maxMissingNonces
      ) {
        const oldest = this.#missingNonces.values().next().value;
        if (oldest === undefined) {
          break;
        }
        this.#missingNonces.delete(oldest);
      }

      const firstMissing = bigNonce - BigInt(missingCount);
      for (let missing = firstMissing; missing < bigNonce; missing += 1n) {
        this.#missingNonces.add(missing);
      }

      this.#newestProcessedNonce = bigNonce;
      return;
    }

    this.#missingNonces.delete(bigNonce);
  }

  #commitGeneration(generation: number): void {
    if (generation <= this.#newestGeneration) {
      return;
    }

    const expiration = this.#clock.now() + DAVE_RATCHET.retentionMilliseconds;
    for (
      let oldGeneration = this.#oldestGeneration;
      oldGeneration < generation;
      oldGeneration += 1
    ) {
      if (!this.#ratchet.hasKey(oldGeneration)) {
        continue;
      }

      const existing = this.#expirations.get(oldGeneration);
      this.#expirations.set(
        oldGeneration,
        existing === undefined ? expiration : Math.min(existing, expiration),
      );
    }

    this.#newestGeneration = generation;
  }

  #cleanupExpiredKeys(): void {
    const now = this.#clock.now();
    for (const [generation, expiration] of this.#expirations) {
      if (now <= expiration) {
        continue;
      }

      this.#ratchet.erase(generation);
      this.#expirations.delete(generation);
    }

    while (
      this.#oldestGeneration < this.#newestGeneration &&
      !this.#ratchet.hasKey(this.#oldestGeneration)
    ) {
      this.#oldestGeneration += 1;
    }
  }

  #maxPlausibleGeneration(): number {
    const elapsedSeconds = Math.floor(
      Math.max(0, this.#clock.now() - this.#ratchetCreatedAt) / 1_000,
    );
    const plausibleFrames = DAVE_RATCHET.maxFramesPerSecond * elapsedSeconds;
    return Math.floor(plausibleFrames / 2 ** DAVE_RATCHET.nonceCounterBits);
  }
}

function toBigNonce(generation: number, syncNonce: number): bigint {
  const counter = BigInt(syncNonce) & NONCE_COUNTER_MASK;
  return (BigInt(generation) << NONCE_COUNTER_BITS) | counter;
}

function assertSyncNonce(syncNonce: number): void {
  if (!Number.isInteger(syncNonce) || syncNonce < 0 || syncNonce > 0xffff_ffff) {
    throw new RangeError("syncNonce must be an unsigned 32-bit integer");
  }
}
