/** DAVE v1 wire sizes plus locally selected defensive ratchet limits. */
export const DAVE_RATCHET = Object.freeze({
  baseSecretBytes: 16,
  generationBits: 8,
  keyBytes: 16,
  maxFramesPerSecond: 50 + 2 * 60,
  maxFutureGenerationGap: 250,
  maxGeneration: 0xffff_ffff,
  maxMissingNonces: 1_000,
  nonceCounterBits: 24,
  nonceBytes: 12,
  retentionMilliseconds: 10_000,
  secretBytes: 32,
  syncNonceBits: 32,
});
