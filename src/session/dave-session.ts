import { DaveError } from "../errors.js";
import {
  decodeDaveGatewayDispatch,
  encodeDaveGatewayWrite,
  type DaveGatewayControlEvent,
  type DaveGatewayWriteCommand,
} from "../internal/control/gateway-codec.js";
import { parseSnowflake } from "../internal/discord/snowflake.js";
import { EpochMediaCoordinator } from "../internal/media/epoch-media-coordinator.js";
import type {
  MlsCommand,
  MlsEngine,
  MlsEngineFactory,
  MlsEpochSnapshot,
  MlsOutput,
  MlsRejectionReason,
  MlsResult,
} from "../internal/mls/engine.js";
import type { DaveExternalSender } from "../internal/mls/external-sender.js";
import { createTsMlsEngine } from "../internal/mls/ts-mls-engine.js";
import { SystemClock, type Clock } from "../internal/time/clock.js";
import type { DaveProtocolVersion } from "../version.js";
import type {
  DaveControlEffect,
  DaveControlNotice,
  DaveControlResult,
  DaveGatewayDispatch,
  DaveOpusResult,
  DaveOpusTransform,
  DaveSession,
  DaveSessionOptions,
} from "./types.js";

interface PreparedProtocolTransition {
  readonly protocolVersion: DaveProtocolVersion;
  readonly transitionId: number;
}

/** @internal */
export interface DaveSessionDependencies {
  readonly clock: Clock;
  readonly engineFactory: MlsEngineFactory;
}

export async function createDaveSession(
  options: DaveSessionOptions,
): Promise<DaveSession> {
  return createDaveSessionWithDependencies(options, {
    clock: new SystemClock(),
    engineFactory: createTsMlsEngine,
  });
}

/** @internal */
export async function createDaveSessionWithDependencies(
  options: DaveSessionOptions,
  dependencies: DaveSessionDependencies,
): Promise<DaveSession> {
  const snapshot = validateOptions(options);
  let engine: MlsEngine;
  try {
    engine = await dependencies.engineFactory(snapshot);
  } catch (cause) {
    throw new DaveError(
      "crypto_unavailable",
      "Could not initialize the DAVE MLS engine",
      { cause },
    );
  }

  try {
    return new DaveSessionImpl(snapshot, dependencies, engine);
  } catch (cause) {
    engine.close();
    throw new DaveError("internal", "Could not initialize the DAVE session", {
      cause,
    });
  }
}

class DaveSessionImpl implements DaveSession {
  readonly #media: EpochMediaCoordinator;
  readonly #options: DaveSessionOptions;
  readonly #roster: Set<string>;

  #activeProtocolVersion: DaveProtocolVersion | undefined;
  #announcedEpoch: bigint | undefined;
  #closePromise: Promise<void> | undefined;
  #closing = false;
  #engine: MlsEngine;
  #externalSender: DaveExternalSender | undefined;
  #failed = false;
  #preparedTransition: PreparedProtocolTransition | undefined;
  #selectedProtocolVersion: DaveProtocolVersion | undefined;
  #tail: Promise<void> = Promise.resolve();

  constructor(
    options: DaveSessionOptions,
    dependencies: DaveSessionDependencies,
    engine: MlsEngine,
  ) {
    this.#options = options;
    this.#engine = engine;
    this.#media = new EpochMediaCoordinator(
      options.selfUserId,
      dependencies.clock,
    );
    this.#roster = new Set([options.selfUserId]);
  }

  get protocolVersion(): DaveProtocolVersion | undefined {
    return this.#activeProtocolVersion;
  }

  handle(dispatch: DaveGatewayDispatch): Promise<DaveControlResult> {
    if (this.#closing) {
      return Promise.reject(closedError());
    }
    if (this.#failed) {
      return Promise.reject(failedError());
    }

    const opcode = dispatch.opcode;
    let event: DaveGatewayControlEvent | undefined;
    let decodeReason: MlsRejectionReason | undefined;
    try {
      event = decodeDaveGatewayDispatch(dispatch);
    } catch (error) {
      decodeReason = error instanceof RangeError ? "malformed" : "unexpected";
    }

    return this.#enqueue(async () => {
      if (this.#failed) {
        throw failedError();
      }
      if (decodeReason !== undefined) {
        if (decodeReason === "unexpected") {
          this.#fail();
        }
        return result(notice(opcode, decodeReason));
      }
      if (event === undefined) {
        return result();
      }

      try {
        return await this.#handleEvent(opcode, event);
      } catch {
        this.#fail();
        return result(notice(opcode, "unexpected"));
      }
    });
  }

  transformOpus(request: DaveOpusTransform): DaveOpusResult {
    if (this.#closing) {
      return { action: "drop", ok: false, reason: "closed" };
    }
    return this.#media.transform(request);
  }

  close(): Promise<void> {
    if (this.#closePromise !== undefined) {
      return this.#closePromise;
    }

    this.#closing = true;
    const close = this.#tail.then(
      () => this.#closeNow(),
      () => this.#closeNow(),
    );
    this.#tail = close;
    this.#closePromise = close;
    return close;
  }

  async #handleEvent(
    opcode: number,
    event: DaveGatewayControlEvent,
  ): Promise<DaveControlResult> {
    switch (event.kind) {
      case "protocol_selected":
        return this.#handleProtocolSelected(opcode, event.protocolVersion);

      case "clients_connected":
        for (const userId of event.userIds) {
          this.#roster.add(userId);
        }
        return result();

      case "client_disconnected":
        if (event.userId !== this.#options.selfUserId) {
          this.#roster.delete(event.userId);
        }
        return result();

      case "prepare_transition":
        return this.#prepareProtocolTransition(
          opcode,
          event.protocolVersion,
          event.transitionId,
        );

      case "execute_transition":
        return this.#executeTransition(event.transitionId);

      case "prepare_epoch":
        return this.#prepareEpoch(
          opcode,
          event.protocolVersion,
          event.epoch,
        );

      case "external_sender":
        return this.#installExternalSender(opcode, event.externalSender);

      case "append_proposals":
        return this.#handleProposalCommand(opcode, {
          expectedMemberIds: this.#expectedMembers(),
          kind: "append_proposals",
          messageVector: event.proposalMessages,
        });

      case "revoke_proposals":
        return this.#handleProposalCommand(opcode, {
          expectedMemberIds: this.#expectedMembers(),
          kind: "revoke_proposals",
          references: event.references,
        });

      case "announce_commit":
        return this.#handleEpochMessage(
          opcode,
          event.transitionId,
          {
            expectedMemberIds: this.#expectedMembers(),
            kind: "apply_commit",
            message: event.commitMessage,
          },
        );

      case "welcome":
        return this.#handleEpochMessage(
          opcode,
          event.transitionId,
          {
            expectedMemberIds: this.#expectedMembers(),
            kind: "join_welcome",
            welcome: event.welcome,
          },
        );
    }
  }

  async #handleProtocolSelected(
    opcode: number,
    protocolVersion: DaveProtocolVersion,
  ): Promise<DaveControlResult> {
    this.#announcedEpoch = undefined;
    this.#selectedProtocolVersion = protocolVersion;
    if (protocolVersion === 0) {
      try {
        this.#media.preparePassthrough(0);
        if (!this.#media.executeTransition(0)) {
          throw new Error("could not execute initial passthrough");
        }
        this.#activeProtocolVersion = 0;
        this.#preparedTransition = undefined;
        return result();
      } catch {
        return result(notice(opcode, "unexpected"));
      }
    }

    return this.#reinitEngine(opcode);
  }

  async #installExternalSender(
    opcode: number,
    externalSender: DaveExternalSender,
  ): Promise<DaveControlResult> {
    clearExternalSender(this.#externalSender);
    this.#externalSender = ownExternalSender(externalSender);
    if (this.#selectedProtocolVersion !== 1) {
      return result();
    }

    const outcome = await this.#engine.advance({
      externalSender: this.#externalSender,
      kind: "set_external_sender",
    });
    if (!outcome.ok || outcome.output.kind !== "none") {
      this.#fail();
      return result(notice(opcode, outcome.ok ? "unexpected" : outcome.reason));
    }
    return result();
  }

  async #prepareEpoch(
    opcode: number,
    protocolVersion: DaveProtocolVersion,
    epoch: bigint,
  ): Promise<DaveControlResult> {
    if (protocolVersion === 0) {
      this.#announcedEpoch = undefined;
      return result();
    }
    if (epoch === 0n) {
      return result(notice(opcode, "invalid"));
    }

    this.#announcedEpoch = epoch;
    if (epoch !== 1n) {
      return result();
    }

    return this.#reinitEngine(opcode);
  }

  #prepareProtocolTransition(
    opcode: number,
    protocolVersion: DaveProtocolVersion,
    transitionId: number,
  ): DaveControlResult {
    try {
      if (protocolVersion === 0) {
        this.#media.preparePassthrough(transitionId);
      } else {
        this.#media.prepareCurrentEpoch(transitionId);
      }
      this.#preparedTransition = { protocolVersion, transitionId };
      return result(...this.#readyOrExecute(transitionId, protocolVersion));
    } catch {
      return result(notice(opcode, "invalid"));
    }
  }

  #executeTransition(transitionId: number): DaveControlResult {
    if (!this.#media.executeTransition(transitionId)) {
      return result();
    }
    if (this.#preparedTransition?.transitionId === transitionId) {
      this.#announcedEpoch = undefined;
      this.#activeProtocolVersion =
        this.#preparedTransition.protocolVersion;
      this.#preparedTransition = undefined;
    }
    return result();
  }

  async #handleProposalCommand(
    opcode: number,
    command: Extract<
      MlsCommand,
      { kind: "append_proposals" | "revoke_proposals" }
    >,
  ): Promise<DaveControlResult> {
    const outcome = await this.#engine.advance(command);
    if (!outcome.ok) {
      if (outcome.reason === "unexpected") {
        this.#fail();
      }
      return result(notice(opcode, outcome.reason));
    }
    if (outcome.output.kind === "none") {
      return result();
    }
    if (outcome.output.kind !== "commit") {
      this.#fail();
      return result(notice(opcode, "unexpected"));
    }
    return result(
      send({
        commitMessage: outcome.output.message,
        kind: "commit_welcome",
        ...(outcome.output.welcome === undefined
          ? {}
          : { welcome: outcome.output.welcome }),
      }),
    );
  }

  async #handleEpochMessage(
    opcode: number,
    transitionId: number,
    command: Extract<MlsCommand, { kind: "apply_commit" | "join_welcome" }>,
  ): Promise<DaveControlResult> {
    const outcome = await this.#engine.advance(command);
    if (!outcome.ok) {
      if (outcome.reason === "unexpected") {
        this.#fail();
        return result(notice(opcode, "unexpected"));
      }
      return this.#recoverInvalidEpochMessage(
        opcode,
        transitionId,
        outcome.reason,
      );
    }
    if (outcome.output.kind !== "epoch") {
      this.#fail();
      return result(notice(opcode, "unexpected"));
    }

    const snapshot = outcome.output.snapshot;
    if (
      this.#announcedEpoch !== undefined &&
      snapshot.epoch !== this.#announcedEpoch
    ) {
      clearEpochSnapshot(snapshot);
      return this.#recoverInvalidEpochMessage(
        opcode,
        transitionId,
        "invalid",
      );
    }

    try {
      this.#media.installEpoch(snapshot, transitionId, 1);
      this.#announcedEpoch = undefined;
      this.#preparedTransition = { protocolVersion: 1, transitionId };
      return result(...this.#readyOrExecute(transitionId, 1));
    } catch {
      this.#fail();
      return result(notice(opcode, "unexpected"));
    }
  }

  async #recoverInvalidEpochMessage(
    opcode: number,
    transitionId: number,
    reason: Extract<MlsRejectionReason, "invalid" | "malformed">,
  ): Promise<DaveControlResult> {
    const effects: DaveControlEffect[] = [
      send({ kind: "invalid_commit_welcome", transitionId }),
    ];
    this.#announcedEpoch = undefined;
    const reinitialized = await this.#engine.advance({
      ...(this.#externalSender === undefined
        ? {}
        : { externalSender: this.#externalSender }),
      kind: "reinit",
    });
    if (!reinitialized.ok || reinitialized.output.kind !== "key_package") {
      this.#fail();
      effects.push(
        notice(
          opcode,
          reinitialized.ok ? "unexpected" : reinitialized.reason,
        ),
      );
      return result(...effects);
    }

    effects.push(
      send({
        keyPackageMessage: reinitialized.output.message,
        kind: "key_package",
      }),
      {
        kind: "notice",
        notice: {
          kind: "recovered",
          opcode: opcode as 29 | 30,
          transitionId,
        },
      },
    );
    return result(...effects);
  }

  async #reinitEngine(opcode: number): Promise<DaveControlResult> {
    const outcome = await this.#engine.advance({
      ...(this.#externalSender === undefined
        ? {}
        : { externalSender: this.#externalSender }),
      kind: "reinit",
    });
    if (!outcome.ok) {
      this.#fail();
      return result(notice(opcode, outcome.reason));
    }
    if (outcome.output.kind !== "key_package") {
      this.#fail();
      return result(notice(opcode, "unexpected"));
    }

    return result(
      send({
        keyPackageMessage: outcome.output.message,
        kind: "key_package",
      }),
    );
  }

  #readyOrExecute(
    transitionId: number,
    protocolVersion: DaveProtocolVersion,
  ): readonly DaveControlEffect[] {
    if (transitionId !== 0) {
      return [send({ kind: "ready_for_transition", transitionId })];
    }
    if (!this.#media.executeTransition(0)) {
      throw new Error("could not execute immediate DAVE transition");
    }
    this.#activeProtocolVersion = protocolVersion;
    this.#announcedEpoch = undefined;
    this.#preparedTransition = undefined;
    return [];
  }

  #expectedMembers(): readonly string[] {
    return [...this.#roster];
  }

  #enqueue(
    task: () => Promise<DaveControlResult>,
  ): Promise<DaveControlResult> {
    const operation = this.#tail.then(task, task);
    this.#tail = operation.then(
      () => undefined,
      () => undefined,
    );
    return operation;
  }

  #closeNow(): void {
    this.#engine.close();
    this.#media.close();
    clearExternalSender(this.#externalSender);
    this.#externalSender = undefined;
    this.#roster.clear();
    this.#preparedTransition = undefined;
    this.#announcedEpoch = undefined;
  }

  #fail(): void {
    if (this.#failed) {
      return;
    }
    this.#failed = true;
    this.#engine.close();
    this.#media.close();
    clearExternalSender(this.#externalSender);
    this.#externalSender = undefined;
    this.#preparedTransition = undefined;
    this.#announcedEpoch = undefined;
  }
}

function validateOptions(options: DaveSessionOptions): DaveSessionOptions {
  try {
    const groupId = parseSnowflake(options.groupId).toString();
    const selfUserId = parseSnowflake(options.selfUserId).toString();
    if (groupId !== options.groupId || selfUserId !== options.selfUserId) {
      throw new RangeError("DAVE identifiers must use canonical decimal text");
    }
    return Object.freeze({ groupId, selfUserId });
  } catch (cause) {
    throw new DaveError(
      "invalid_configuration",
      "DAVE groupId and selfUserId must be canonical uint64 strings",
      { cause },
    );
  }
}

function result(...effects: readonly DaveControlEffect[]): DaveControlResult {
  return { effects };
}

function send(command: DaveGatewayWriteCommand): DaveControlEffect {
  return { kind: "send", message: encodeDaveGatewayWrite(command) };
}

function notice(
  opcode: number,
  reason: MlsRejectionReason,
): DaveControlEffect {
  const value: DaveControlNotice = { kind: "discarded", opcode, reason };
  return { kind: "notice", notice: value };
}

function ownExternalSender(sender: DaveExternalSender): DaveExternalSender {
  return {
    credentialIdentity: Uint8Array.from(sender.credentialIdentity),
    signaturePublicKey: Uint8Array.from(sender.signaturePublicKey),
  };
}

function clearExternalSender(sender: DaveExternalSender | undefined): void {
  sender?.credentialIdentity.fill(0);
  sender?.signaturePublicKey.fill(0);
}

function clearEpochSnapshot(snapshot: MlsEpochSnapshot): void {
  for (const member of snapshot.members) {
    member.baseSecret.fill(0);
  }
}

function closedError(): DaveError {
  return new DaveError("closed", "The DAVE session is closed");
}

function failedError(): DaveError {
  return new DaveError(
    "invalid_state",
    "The DAVE session failed closed after an internal MLS error",
  );
}
