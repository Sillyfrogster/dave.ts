import type { Clock } from "../time/clock.js";
import {
  type ReceiveKeyFailure,
  ReceiverKeyRatchet,
} from "../ratchet/receiver-key-ratchet.js";
import { SenderKeyRatchet } from "../ratchet/sender-key-ratchet.js";
import {
  isOpusSilencePacket,
  type ProtectOpusFrameResult,
  protectOpusFrame,
  readEncryptedOpusNonce,
  type UnprotectOpusFrameResult,
  unprotectOpusFrame,
} from "./opus-frame.js";

/**
 * Conservative local work limit, not the transport's exact MTU. One protected
 * packet reserves at most 16 footer bytes (8-byte tag, 5-byte uint32 ULEB128
 * nonce, size, and marker).
 */
const MAX_PROTECTED_OPUS_PACKET_BYTES = 0xffff;
const MAX_PLAINTEXT_OPUS_PACKET_BYTES =
  MAX_PROTECTED_OPUS_PACKET_BYTES - 16;

export type OpusMediaDropReason =
  | ReceiveKeyFailure
  | "malformed_frame";

export type UnprotectOpusMediaResult =
  | Exclude<UnprotectOpusFrameResult, { readonly ok: false }>
  | {
      readonly action: "drop";
      readonly ok: false;
      readonly reason: OpusMediaDropReason;
    };

/** Owns nonce allocation and snapshots each outbound frame before encryption. */
export class OpusMediaSender {
  readonly #ratchet: SenderKeyRatchet;
  #closed = false;

  constructor(baseSecret: Uint8Array) {
    this.#ratchet = new SenderKeyRatchet(baseSecret);
  }

  protect(frame: Uint8Array): ProtectOpusFrameResult {
    if (this.#closed) {
      throw new Error("Opus media sender is closed");
    }

    const byteLength = frame.byteLength;
    if (byteLength === 0 || byteLength > MAX_PLAINTEXT_OPUS_PACKET_BYTES) {
      throw new RangeError("Opus packet length is outside the supported range");
    }

    const input = snapshotFrame(frame, byteLength);

    if (isOpusSilencePacket(input)) {
      return {
        frame: input,
        protection: "passthrough",
      };
    }

    return this.#ratchet.withNextKey(({ key, syncNonce }) =>
      protectOpusFrame(key, syncNonce, input),
    );
  }

  close(): void {
    if (this.#closed) {
      return;
    }

    this.#closed = true;
    this.#ratchet.close();
  }
}

/** Owns key retention and commits replay state only after authentication. */
export class OpusMediaReceiver {
  readonly #ratchet: ReceiverKeyRatchet;
  #closed = false;

  constructor(baseSecret: Uint8Array, clock: Clock) {
    this.#ratchet = new ReceiverKeyRatchet(baseSecret, clock);
  }

  unprotect(frame: Uint8Array): UnprotectOpusMediaResult {
    if (this.#closed) {
      throw new Error("Opus media receiver is closed");
    }

    const byteLength = frame.byteLength;
    if (byteLength === 0 || byteLength > MAX_PROTECTED_OPUS_PACKET_BYTES) {
      return {
        action: "drop",
        ok: false,
        reason: "malformed_frame",
      };
    }

    const input = snapshotFrame(frame, byteLength);

    if (isOpusSilencePacket(input)) {
      return {
        frame: input,
        ok: true,
        protection: "passthrough",
      };
    }

    const nonce = readEncryptedOpusNonce(input);
    if (nonce === undefined) {
      return {
        action: "drop",
        ok: false,
        reason: "malformed_frame",
      };
    }

    const attempted = this.#ratchet.attempt(nonce, (key) => {
      const result = unprotectOpusFrame(key, input);
      return result.ok
        ? { authenticated: true as const, value: result }
        : { authenticated: false as const };
    });

    if (!attempted.ok) {
      return {
        action: "drop",
        ok: false,
        reason: attempted.reason,
      };
    }

    return attempted.value;
  }

  close(): void {
    if (this.#closed) {
      return;
    }

    this.#closed = true;
    this.#ratchet.close();
  }
}

function snapshotFrame(frame: Uint8Array, byteLength: number): Uint8Array {
  const snapshot = new Uint8Array(byteLength);
  snapshot.set(frame.subarray(0, byteLength));
  return snapshot;
}
