import type { DaveExternalSender } from "./external-sender.js";

export interface MlsEngineOptions {
  readonly groupId: string;
  readonly selfUserId: string;
}

/** A command from the DAVE session to MLS. */
export type MlsCommand =
  | {
      readonly kind: "reinit";
      readonly externalSender?: DaveExternalSender;
    }
  | {
      readonly kind: "set_external_sender";
      readonly externalSender: DaveExternalSender;
    }
  | {
      readonly expectedMemberIds: readonly string[];
      readonly kind: "append_proposals";
      readonly messageVector: Uint8Array;
    }
  | {
      readonly expectedMemberIds: readonly string[];
      readonly kind: "revoke_proposals";
      readonly references: readonly Uint8Array[];
    }
  | {
      readonly expectedMemberIds: readonly string[];
      readonly kind: "apply_commit";
      readonly message: Uint8Array;
    }
  | {
      readonly expectedMemberIds: readonly string[];
      readonly kind: "join_welcome";
      readonly welcome: Uint8Array;
    };

export type MlsRejectionReason = "invalid" | "malformed" | "unexpected";

/**
 * One participant's DAVE media exporter output for a new epoch. The 16-byte
 * `baseSecret` is owned by the receiver, which must clear it after
 * installation.
 */
export interface MlsEpochMember {
  readonly baseSecret: Uint8Array;
  readonly userId: string;
}

/** A next epoch with unique canonical member IDs. */
export interface MlsEpochSnapshot {
  readonly epoch: bigint;
  readonly members: readonly MlsEpochMember[];
}

/** KeyPackages and Welcome values use their bare RFC 9420 forms. */
export type MlsOutput =
  | {
      readonly kind: "none";
    }
  | {
      readonly kind: "key_package";
      readonly message: Uint8Array;
    }
  | {
      readonly kind: "commit";
      readonly message: Uint8Array;
      readonly welcome?: Uint8Array;
    }
  | {
      readonly kind: "epoch";
      readonly snapshot: MlsEpochSnapshot;
    };

export type MlsResult =
  | {
      readonly ok: false;
      readonly reason: MlsRejectionReason;
    }
  | {
      readonly ok: true;
      readonly output: MlsOutput;
    };

/**
 * Owns the DAVE MLS lifecycle. Calls cannot overlap. Commits remain staged
 * until the gateway confirms one. Closing clears owned secrets.
 */
export interface MlsEngine {
  advance(command: MlsCommand): Promise<MlsResult>;
  close(): void;
}

export type MlsEngineFactory = (
  options: MlsEngineOptions,
) => Promise<MlsEngine>;
