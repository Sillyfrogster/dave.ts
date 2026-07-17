import { parseSnowflake } from "../discord/snowflake.js";
import type { MlsEpochSnapshot } from "../mls/engine.js";
import type { Clock } from "../time/clock.js";
import type {
  DaveMediaDropReason,
  DaveOpusResult,
  DaveOpusTransform,
} from "../../session/types.js";
import {
  OpusMediaReceiver,
  OpusMediaSender,
} from "./opus-media-cryptor.js";
import {
  isOpusSilencePacket,
  readEncryptedOpusNonce,
} from "./opus-frame.js";

const OLD_EPOCH_RETENTION_MILLISECONDS = 10_000;
const MAX_PROTECTED_OPUS_PACKET_BYTES = 0xffff;
const MAX_PLAINTEXT_OPUS_PACKET_BYTES =
  MAX_PROTECTED_OPUS_PACKET_BYTES - 16;
const UINT16_MAX = 0xffff;
const UINT64_MAX = 0xffff_ffff_ffff_ffffn;

type OutboundMode = "encrypted" | "not_ready" | "passthrough";

type PreparedTransition =
  | {
      readonly kind: "epoch";
      readonly sender: OpusMediaSender;
      readonly transitionId: number;
    }
  | {
      readonly kind: "current_epoch" | "passthrough";
      readonly transitionId: number;
    };

interface ReceiverEpoch {
  readonly epoch: bigint;
  readonly receiver: OpusMediaReceiver;
  expiresAt: number | undefined;
}

interface CopiedEpochMember {
  readonly baseSecret: Uint8Array;
  readonly userId: string;
}

interface CreatedReceiver {
  readonly epoch: bigint;
  readonly receiver: OpusMediaReceiver;
  readonly userId: string;
}

/**
 * Coordinates prepared DAVE protocol transitions with per-epoch Opus keys.
 * Receive keys are installed at once. Send keys wait for the transition.
 * Installing an epoch consumes its base secrets.
 */
export class EpochMediaCoordinator {
  readonly #clock: Clock;
  readonly #receivers = new Map<string, ReceiverEpoch[]>();
  readonly #selfUserId: string;
  #closed = false;
  #currentEpoch: bigint | undefined;
  #currentSender: OpusMediaSender | undefined;
  #outboundMode: OutboundMode = "not_ready";
  #prepared: PreparedTransition | undefined;
  #receivePassthrough = false;
  #receivePassthroughUntil: number | undefined;

  constructor(selfUserId: string, clock: Clock) {
    this.#selfUserId = canonicalizeUserId(selfUserId);
    this.#clock = clock;
  }

  installEpoch(
    snapshot: MlsEpochSnapshot,
    transitionId: number,
    protocolVersion: 1,
  ): void {
    const sourceMembers = Array.from(snapshot.members);
    const copiedMembers: CopiedEpochMember[] = [];

    try {
      this.#assertOpen();
      assertTransitionId(transitionId);
      assertProtocolVersion(protocolVersion);
      assertEpoch(snapshot.epoch);

      const userIds = new Set<string>();
      for (const member of sourceMembers) {
        const userId = canonicalizeUserId(member.userId);
        if (userIds.has(userId)) {
          throw new RangeError(`duplicate MLS epoch member ${userId}`);
        }
        userIds.add(userId);

        if (
          !(member.baseSecret instanceof Uint8Array) ||
          member.baseSecret.byteLength !== 16
        ) {
          throw new RangeError(
            "MLS epoch base secrets must contain exactly 16 bytes",
          );
        }

        copiedMembers.push({
          baseSecret: Uint8Array.from(member.baseSecret),
          userId,
        });
      }

      const selfMember = copiedMembers.find(
        (member) => member.userId === this.#selfUserId,
      );
      if (selfMember === undefined) {
        throw new RangeError("MLS epoch snapshot does not contain the local user");
      }

      const createdReceivers: CreatedReceiver[] = [];
      let stagedSender: OpusMediaSender | undefined;
      let published = false;

      try {
        for (const member of copiedMembers) {
          createdReceivers.push({
            epoch: snapshot.epoch,
            receiver: new OpusMediaReceiver(member.baseSecret, this.#clock),
            userId: member.userId,
          });
        }
        stagedSender = new OpusMediaSender(selfMember.baseSecret);

        const now = this.#clock.now();
        this.#pruneExpiredReceivers(now);
        for (const epochs of this.#receivers.values()) {
          for (const epoch of epochs) {
            epoch.expiresAt ??= now + OLD_EPOCH_RETENTION_MILLISECONDS;
          }
        }

        for (const created of createdReceivers) {
          const epochs = this.#receivers.get(created.userId) ?? [];
          epochs.unshift({
            epoch: created.epoch,
            expiresAt: undefined,
            receiver: created.receiver,
          });
          this.#receivers.set(created.userId, epochs);
        }

        this.#currentEpoch = snapshot.epoch;
        this.#replacePrepared({
          kind: "epoch",
          sender: stagedSender,
          transitionId,
        });
        published = true;
      } finally {
        if (!published) {
          stagedSender?.close();
          for (const created of createdReceivers) {
            created.receiver.close();
          }
        }
      }
    } finally {
      for (const member of copiedMembers) {
        member.baseSecret.fill(0);
      }
      for (const member of sourceMembers) {
        if (member.baseSecret instanceof Uint8Array) {
          member.baseSecret.fill(0);
        }
      }
    }
  }

  preparePassthrough(transitionId: number): void {
    this.#assertOpen();
    assertTransitionId(transitionId);
    this.#receivePassthrough = true;
    this.#receivePassthroughUntil = undefined;
    this.#replacePrepared({ kind: "passthrough", transitionId });
  }

  prepareCurrentEpoch(transitionId: number, protocolVersion: 1 = 1): void {
    this.#assertOpen();
    assertTransitionId(transitionId);
    assertProtocolVersion(protocolVersion);
    if (this.#currentSender === undefined) {
      throw new Error("no current MLS epoch is available");
    }

    this.#replacePrepared({ kind: "current_epoch", transitionId });
  }

  executeTransition(transitionId: number): boolean {
    if (this.#closed || this.#prepared?.transitionId !== transitionId) {
      return false;
    }

    const prepared = this.#prepared;
    this.#prepared = undefined;
    const now = this.#clock.now();
    this.#pruneExpiredReceivers(now);

    switch (prepared.kind) {
      case "epoch":
        this.#currentSender?.close();
        this.#currentSender = prepared.sender;
        this.#outboundMode = "encrypted";
        this.#beginEncryptedReceive(now);
        break;
      case "current_epoch":
        this.#outboundMode = "encrypted";
        this.#restoreCurrentReceiverEpoch();
        this.#beginEncryptedReceive(now);
        break;
      case "passthrough":
        this.#outboundMode = "passthrough";
        this.#expireCurrentReceiverEpoch(
          now + OLD_EPOCH_RETENTION_MILLISECONDS,
        );
        break;
    }

    return true;
  }

  transform(request: DaveOpusTransform): DaveOpusResult {
    if (this.#closed) {
      return drop("closed");
    }

    if (request.direction === "send") {
      return this.#transformSend(request.frame);
    }
    return this.#transformReceive(request.senderId, request.frame);
  }

  close(): void {
    if (this.#closed) {
      return;
    }

    this.#closed = true;
    if (this.#prepared?.kind === "epoch") {
      this.#prepared.sender.close();
    }
    this.#prepared = undefined;
    this.#currentSender?.close();
    this.#currentSender = undefined;
    this.#currentEpoch = undefined;
    this.#receivePassthrough = false;
    this.#receivePassthroughUntil = undefined;

    for (const epochs of this.#receivers.values()) {
      for (const epoch of epochs) {
        epoch.receiver.close();
      }
    }
    this.#receivers.clear();
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new Error("epoch media coordinator is closed");
    }
  }

  #pruneExpiredReceivers(now: number): void {
    for (const [userId, epochs] of this.#receivers) {
      const retained: ReceiverEpoch[] = [];
      for (const epoch of epochs) {
        if (epoch.expiresAt !== undefined && now >= epoch.expiresAt) {
          epoch.receiver.close();
        } else {
          retained.push(epoch);
        }
      }

      if (retained.length === 0) {
        this.#receivers.delete(userId);
      } else if (retained.length !== epochs.length) {
        this.#receivers.set(userId, retained);
      }
    }
  }

  #beginEncryptedReceive(now: number): void {
    if (this.#receivePassthrough) {
      this.#receivePassthrough = false;
      this.#receivePassthroughUntil =
        now + OLD_EPOCH_RETENTION_MILLISECONDS;
    }
  }

  #expireCurrentReceiverEpoch(expiresAt: number): void {
    if (this.#currentEpoch === undefined) {
      return;
    }

    for (const epochs of this.#receivers.values()) {
      for (const epoch of epochs) {
        if (epoch.epoch === this.#currentEpoch) {
          epoch.expiresAt = expiresAt;
        }
      }
    }
  }

  #restoreCurrentReceiverEpoch(): void {
    if (this.#currentEpoch === undefined) {
      return;
    }

    for (const epochs of this.#receivers.values()) {
      for (const epoch of epochs) {
        if (epoch.epoch === this.#currentEpoch) {
          epoch.expiresAt = undefined;
        }
      }
    }
  }

  #replacePrepared(prepared: PreparedTransition): void {
    if (this.#prepared?.kind === "epoch") {
      this.#prepared.sender.close();
    }
    this.#prepared = prepared;
  }

  #transformReceive(senderId: string, frame: Uint8Array): DaveOpusResult {
    let canonicalSenderId: string;
    try {
      canonicalSenderId = canonicalizeUserId(senderId);
    } catch {
      return drop("unknown_sender");
    }

    const input = snapshotPacket(frame, MAX_PROTECTED_OPUS_PACKET_BYTES);
    if (input === undefined) {
      return drop("malformed_frame");
    }

    if (isOpusSilencePacket(input)) {
      return passthrough(input);
    }

    const now = this.#clock.now();
    this.#pruneExpiredReceivers(now);
    const epochs = this.#receivers.get(canonicalSenderId);
    const encryptedNonce = readEncryptedOpusNonce(input);

    if (encryptedNonce === undefined) {
      if (this.#canReceivePassthrough(now)) {
        return passthrough(input);
      }
      return epochs === undefined
        ? drop("unknown_sender")
        : drop("malformed_frame");
    }

    if (epochs === undefined) {
      return drop("unknown_sender");
    }

    let failure: DaveMediaDropReason = "authentication_failed";
    for (const epoch of epochs) {
      const result = epoch.receiver.unprotect(input);
      if (result.ok) {
        return {
          frame: result.frame,
          ok: true,
          protection: result.protection,
        };
      }
      failure = preferredFailure(failure, result.reason);
    }

    return drop(failure);
  }

  #canReceivePassthrough(now: number): boolean {
    if (this.#receivePassthrough) {
      return true;
    }
    if (
      this.#receivePassthroughUntil !== undefined &&
      now < this.#receivePassthroughUntil
    ) {
      return true;
    }

    this.#receivePassthroughUntil = undefined;
    return false;
  }

  #transformSend(frame: Uint8Array): DaveOpusResult {
    const input = snapshotPacket(frame, MAX_PLAINTEXT_OPUS_PACKET_BYTES);
    if (input === undefined) {
      return drop("malformed_frame");
    }

    if (isOpusSilencePacket(input)) {
      return passthrough(input);
    }

    if (this.#outboundMode === "passthrough") {
      return passthrough(input);
    }
    if (
      this.#outboundMode !== "encrypted" ||
      this.#currentSender === undefined
    ) {
      return drop("not_ready");
    }

    const result = this.#currentSender.protect(input);
    return {
      frame: result.frame,
      ok: true,
      protection: result.protection,
    };
  }
}

function assertEpoch(epoch: bigint): void {
  if (typeof epoch !== "bigint" || epoch < 0n || epoch > UINT64_MAX) {
    throw new RangeError("MLS epoch must be an unsigned 64-bit integer");
  }
}

function assertProtocolVersion(protocolVersion: number): void {
  if (protocolVersion !== 1) {
    throw new RangeError("media protocol version must be 1");
  }
}

function assertTransitionId(transitionId: number): void {
  if (
    !Number.isInteger(transitionId) ||
    transitionId < 0 ||
    transitionId > UINT16_MAX
  ) {
    throw new RangeError("transitionId must be an unsigned 16-bit integer");
  }
}

function canonicalizeUserId(userId: string): string {
  return parseSnowflake(userId).toString();
}

function drop(reason: DaveMediaDropReason): DaveOpusResult {
  return { action: "drop", ok: false, reason };
}

function passthrough(frame: Uint8Array): DaveOpusResult {
  return { frame, ok: true, protection: "passthrough" };
}

function preferredFailure(
  current: DaveMediaDropReason,
  candidate: DaveMediaDropReason,
): DaveMediaDropReason {
  return failurePriority(candidate) > failurePriority(current)
    ? candidate
    : current;
}

function failurePriority(reason: DaveMediaDropReason): number {
  switch (reason) {
    case "replayed":
      return 3;
    case "generation_too_far":
      return 2;
    case "authentication_failed":
      return 1;
    default:
      return 0;
  }
}

function snapshotPacket(
  frame: Uint8Array,
  maximumBytes: number,
): Uint8Array | undefined {
  if (
    !(frame instanceof Uint8Array) ||
    frame.byteLength === 0 ||
    frame.byteLength > maximumBytes
  ) {
    return undefined;
  }

  return Uint8Array.from(frame);
}
