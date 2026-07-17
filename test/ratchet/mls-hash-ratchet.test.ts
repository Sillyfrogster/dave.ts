import { describe, expect, test } from "bun:test";

import {
  deriveTreeSecret,
  MlsHashRatchet,
} from "../../src/internal/ratchet/mls-hash-ratchet.ts";

interface HashRatchetFixture {
  readonly baseSecret: string;
  readonly generations: readonly {
    readonly generation: number;
    readonly key: string;
    readonly nonce: string;
  }[];
}

const fixture = (await Bun.file(
  new URL("../fixtures/libdave-v1.1.1/hash-ratchet.json", import.meta.url),
).json()) as HashRatchetFixture;

describe("MLS hash ratchet", () => {
  test("matches pinned libdave MLS++ differential vectors", () => {
    const expected = new Map(
      fixture.generations.map((entry) => [entry.generation, entry]),
    );
    let secret = fromHex(fixture.baseSecret);
    const lastGeneration = fixture.generations.at(-1)!.generation;

    for (let generation = 0; generation <= lastGeneration; generation += 1) {
      const vector = expected.get(generation);
      if (vector !== undefined) {
        expect(
          toHex(deriveTreeSecret(secret, "key", generation, 16)),
        ).toBe(vector.key);
        expect(
          toHex(deriveTreeSecret(secret, "nonce", generation, 12)),
        ).toBe(vector.nonce);
      }

      if (generation < lastGeneration) {
        const nextSecret = deriveTreeSecret(secret, "secret", generation, 32);
        secret.fill(0);
        secret = nextSecret;
      }
    }

    secret.fill(0);
  });

  test("matches cached generation keys and erases temporary copies", () => {
    const baseSecret = fromHex(fixture.baseSecret);
    const ratchet = new MlsHashRatchet(baseSecret);
    baseSecret.fill(0xff);

    for (const vector of fixture.generations) {
      let temporaryKey: Uint8Array | undefined;
      const keyHex = ratchet.withKey(vector.generation, (key) => {
        temporaryKey = key;
        return toHex(key);
      });

      expect(keyHex).toBe(vector.key);
      expect(temporaryKey?.every((byte) => byte === 0)).toBe(true);
    }

    ratchet.erase(1);
    expect(() => ratchet.withKey(1, () => undefined)).toThrow(
      "generation 1 is no longer available",
    );

    ratchet.close();
    expect(() => ratchet.withKey(255, () => undefined)).toThrow(
      "key ratchet is closed",
    );
  });

});

function fromHex(value: string): Uint8Array {
  return Uint8Array.from(Buffer.from(value, "hex"));
}

function toHex(value: Uint8Array): string {
  return Buffer.from(value).toString("hex");
}
