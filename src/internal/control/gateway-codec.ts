import type {
  DaveGatewayDispatch,
  DaveGatewayWrite,
} from "../../session/types.js";
import type { DaveProtocolVersion } from "../../version.js";
import { decodeMlsVector } from "../binary/mls-vector.js";
import { parseSnowflake } from "../discord/snowflake.js";
import {
  decodeDaveExternalSender,
  type DaveExternalSender,
} from "../mls/external-sender.js";

const SELECT_PROTOCOL_ACK_OPCODE = 4;
const CLIENTS_CONNECT_OPCODE = 11;
const CLIENT_DISCONNECT_OPCODE = 13;
const PREPARE_TRANSITION_OPCODE = 21;
const EXECUTE_TRANSITION_OPCODE = 22;
const READY_FOR_TRANSITION_OPCODE = 23;
const PREPARE_EPOCH_OPCODE = 24;
const EXTERNAL_SENDER_OPCODE = 25;
const KEY_PACKAGE_OPCODE = 26;
const PROPOSALS_OPCODE = 27;
const COMMIT_WELCOME_OPCODE = 28;
const ANNOUNCE_COMMIT_OPCODE = 29;
const WELCOME_OPCODE = 30;
const INVALID_COMMIT_WELCOME_OPCODE = 31;

const APPEND_PROPOSALS_OPERATION = 0;
const REVOKE_PROPOSALS_OPERATION = 1;
const HASH_REFERENCE_BYTES = 32;

/**
 * Local resource limit, not a protocol maximum. One MiB bounds copies and
 * decoder work before any MLS dependency sees remote bytes.
 */
const MAX_MLS_CONTROL_BYTES = 1024 * 1024;
const MAX_HASH_REFERENCES = 4096;
const MAX_CONNECTED_USERS_PER_DISPATCH = 4096;
const UINT16_MAX = 0xffff;

/** Inbound byte fields are owned copies. */
export type DaveGatewayControlEvent =
  | {
      readonly kind: "protocol_selected";
      readonly protocolVersion: DaveProtocolVersion;
    }
  | {
      readonly kind: "clients_connected";
      readonly userIds: readonly string[];
    }
  | {
      readonly kind: "client_disconnected";
      readonly userId: string;
    }
  | {
      readonly kind: "prepare_transition";
      readonly protocolVersion: DaveProtocolVersion;
      readonly transitionId: number;
    }
  | {
      readonly kind: "execute_transition";
      readonly transitionId: number;
    }
  | {
      readonly epoch: bigint;
      readonly kind: "prepare_epoch";
      readonly protocolVersion: DaveProtocolVersion;
    }
  | {
      readonly externalSender: DaveExternalSender;
      readonly kind: "external_sender";
    }
  | {
      readonly kind: "append_proposals";
      readonly proposalMessages: Uint8Array;
    }
  | {
      readonly kind: "revoke_proposals";
      readonly references: readonly Uint8Array[];
    }
  | {
      readonly commitMessage: Uint8Array;
      readonly kind: "announce_commit";
      readonly transitionId: number;
    }
  | {
      readonly kind: "welcome";
      readonly transitionId: number;
      readonly welcome: Uint8Array;
    };

/** `commit_welcome` includes a bare Welcome only when members are added. */
export type DaveGatewayWriteCommand =
  | {
      readonly kind: "ready_for_transition";
      readonly transitionId: number;
    }
  | {
      readonly keyPackageMessage: Uint8Array;
      readonly kind: "key_package";
    }
  | {
      readonly commitMessage: Uint8Array;
      readonly kind: "commit_welcome";
      readonly welcome?: Uint8Array;
    }
  | {
      readonly kind: "invalid_commit_welcome";
      readonly transitionId: number;
    };

/** Ignores other opcodes. Invalid DAVE messages throw `RangeError`. */
export function decodeDaveGatewayDispatch(
  dispatch: DaveGatewayDispatch,
): DaveGatewayControlEvent | undefined {
  if (dispatch.encoding === "json") {
    if (isBinaryInboundOpcode(dispatch.opcode)) {
      throw new RangeError(
        `DAVE gateway opcode ${dispatch.opcode} requires binary data`,
      );
    }

    return decodeJsonDispatch(dispatch.opcode, dispatch.data);
  }

  if (isJsonInboundOpcode(dispatch.opcode)) {
    throw new RangeError(
      `DAVE gateway opcode ${dispatch.opcode} requires JSON data`,
    );
  }

  return decodeBinaryDispatch(dispatch.opcode, dispatch.payload);
}

export function encodeDaveGatewayWrite(
  command: DaveGatewayWriteCommand,
): DaveGatewayWrite {
  switch (command.kind) {
    case "ready_for_transition":
      return {
        data: { transition_id: validateTransitionId(command.transitionId) },
        encoding: "json",
        opcode: READY_FOR_TRANSITION_OPCODE,
      };

    case "key_package":
      return {
        encoding: "binary",
        opcode: KEY_PACKAGE_OPCODE,
        payload: snapshotNonemptyMlsBytes(
          command.keyPackageMessage,
          "KeyPackage",
        ),
      };

    case "commit_welcome": {
      const commit = validateMlsBytes(
        command.commitMessage,
        "Commit MLSMessage",
      );
      const welcome =
        command.welcome === undefined
          ? undefined
          : validateMlsBytes(command.welcome, "Welcome");
      const byteLength = commit.byteLength + (welcome?.byteLength ?? 0);
      if (byteLength > MAX_MLS_CONTROL_BYTES) {
        throw new RangeError(
          "DAVE Commit/Welcome exceeds the configured byte limit",
        );
      }

      const payload = new Uint8Array(byteLength);
      payload.set(commit);
      if (welcome !== undefined) {
        payload.set(welcome, commit.byteLength);
      }

      return {
        encoding: "binary",
        opcode: COMMIT_WELCOME_OPCODE,
        payload,
      };
    }

    case "invalid_commit_welcome":
      return {
        data: { transition_id: validateTransitionId(command.transitionId) },
        encoding: "json",
        opcode: INVALID_COMMIT_WELCOME_OPCODE,
      };
  }
}

function decodeJsonDispatch(
  opcode: number,
  data: unknown,
): DaveGatewayControlEvent | undefined {
  switch (opcode) {
    case SELECT_PROTOCOL_ACK_OPCODE: {
      const value = requireRecord(data, opcode);
      return {
        kind: "protocol_selected",
        protocolVersion: requireProtocolVersion(
          value.dave_protocol_version,
          "dave_protocol_version",
        ),
      };
    }

    case CLIENTS_CONNECT_OPCODE: {
      const value = requireRecord(data, opcode);
      const userIds = value.user_ids;
      if (
        !Array.isArray(userIds) ||
        userIds.length === 0 ||
        userIds.length > MAX_CONNECTED_USERS_PER_DISPATCH
      ) {
        throw new RangeError(
          "DAVE clients_connect user_ids is outside the supported range",
        );
      }

      const snapshot = new Array<string>(userIds.length);
      const unique = new Set<string>();
      for (let index = 0; index < userIds.length; index += 1) {
        const userId = requireSnowflake(userIds[index], "user_ids entry");
        if (unique.has(userId)) {
          throw new RangeError("DAVE clients_connect contains a duplicate user ID");
        }

        unique.add(userId);
        snapshot[index] = userId;
      }

      return { kind: "clients_connected", userIds: snapshot };
    }

    case CLIENT_DISCONNECT_OPCODE: {
      const value = requireRecord(data, opcode);
      return {
        kind: "client_disconnected",
        userId: requireSnowflake(value.user_id, "user_id"),
      };
    }

    case PREPARE_TRANSITION_OPCODE: {
      const value = requireRecord(data, opcode);
      return {
        kind: "prepare_transition",
        protocolVersion: requireProtocolVersion(
          value.protocol_version,
          "protocol_version",
        ),
        transitionId: requireTransitionId(value.transition_id),
      };
    }

    case EXECUTE_TRANSITION_OPCODE: {
      const value = requireRecord(data, opcode);
      return {
        kind: "execute_transition",
        transitionId: requireTransitionId(value.transition_id),
      };
    }

    case PREPARE_EPOCH_OPCODE: {
      const value = requireRecord(data, opcode);
      return {
        epoch: requireEpoch(value.epoch),
        kind: "prepare_epoch",
        protocolVersion: requireProtocolVersion(
          value.protocol_version,
          "protocol_version",
        ),
      };
    }

    default:
      return undefined;
  }
}

function decodeBinaryDispatch(
  opcode: number,
  payload: Uint8Array,
): DaveGatewayControlEvent | undefined {
  switch (opcode) {
    case EXTERNAL_SENDER_OPCODE:
      return {
        externalSender: decodeDaveExternalSender(payload),
        kind: "external_sender",
      };

    case PROPOSALS_OPCODE:
      return decodeProposals(payload);

    case ANNOUNCE_COMMIT_OPCODE: {
      const input = snapshotBoundedPayload(payload, "announce Commit");
      if (input.byteLength < 2) {
        throw new RangeError("DAVE announce Commit payload is truncated");
      }

      return {
        commitMessage: input.slice(2),
        kind: "announce_commit",
        transitionId: readUint16(input, 0),
      };
    }

    case WELCOME_OPCODE: {
      const input = snapshotBoundedPayload(payload, "Welcome");
      if (input.byteLength < 2) {
        throw new RangeError("DAVE Welcome payload is truncated");
      }

      return {
        kind: "welcome",
        transitionId: readUint16(input, 0),
        welcome: input.slice(2),
      };
    }

    default:
      return undefined;
  }
}

function decodeProposals(payload: Uint8Array): DaveGatewayControlEvent {
  const input = snapshotBoundedPayload(payload, "proposals");
  if (input.byteLength < 2) {
    throw new RangeError("DAVE proposals payload is truncated");
  }

  const operation = input[0]!;
  if (
    operation !== APPEND_PROPOSALS_OPERATION &&
    operation !== REVOKE_PROPOSALS_OPERATION
  ) {
    throw new RangeError("DAVE proposals operation is unsupported");
  }

  const vector = decodeMlsVector(
    input,
    MAX_MLS_CONTROL_BYTES - 1,
    1,
    input.byteLength,
  );
  if (1 + vector.bytesRead !== input.byteLength) {
    throw new RangeError("DAVE proposals payload has trailing data");
  }

  if (operation === APPEND_PROPOSALS_OPERATION) {
    return {
      kind: "append_proposals",
      proposalMessages: Uint8Array.from(vector.value),
    };
  }

  return {
    kind: "revoke_proposals",
    references: decodeHashReferences(vector.value),
  };
}

function decodeHashReferences(input: Uint8Array): readonly Uint8Array[] {
  const references: Uint8Array[] = [];
  let offset = 0;

  while (offset < input.byteLength) {
    if (references.length === MAX_HASH_REFERENCES) {
      throw new RangeError(
        "DAVE proposal revocation exceeds the reference-count limit",
      );
    }

    const decoded = decodeMlsVector(
      input,
      HASH_REFERENCE_BYTES,
      offset,
      input.byteLength,
    );
    if (decoded.value.byteLength !== HASH_REFERENCE_BYTES) {
      throw new RangeError(
        `DAVE proposal HashReference must contain ${HASH_REFERENCE_BYTES} bytes`,
      );
    }

    references.push(Uint8Array.from(decoded.value));
    offset += decoded.bytesRead;
  }

  return references;
}

function snapshotBoundedPayload(
  payload: Uint8Array,
  description: string,
): Uint8Array {
  if (!(payload instanceof Uint8Array)) {
    throw new RangeError(`DAVE ${description} payload must be bytes`);
  }

  if (payload.byteLength > MAX_MLS_CONTROL_BYTES) {
    throw new RangeError(
      `DAVE ${description} payload exceeds the configured byte limit`,
    );
  }

  return Uint8Array.from(payload);
}

function snapshotNonemptyMlsBytes(
  input: Uint8Array,
  description: string,
): Uint8Array {
  return Uint8Array.from(validateMlsBytes(input, description));
}

function validateMlsBytes(
  input: Uint8Array,
  description: string,
): Uint8Array {
  if (!(input instanceof Uint8Array)) {
    throw new RangeError(`DAVE ${description} must be bytes`);
  }

  if (input.byteLength === 0 || input.byteLength > MAX_MLS_CONTROL_BYTES) {
    throw new RangeError(
      `DAVE ${description} length is outside the supported range`,
    );
  }

  return input;
}

function requireRecord(value: unknown, opcode: number): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new RangeError(`DAVE gateway opcode ${opcode} data must be an object`);
  }

  return value as Record<string, unknown>;
}

function requireProtocolVersion(
  value: unknown,
  name: string,
): DaveProtocolVersion {
  if (value !== 0 && value !== 1) {
    throw new RangeError(`DAVE ${name} must be protocol version 0 or 1`);
  }

  return value;
}

function requireSnowflake(value: unknown, name: string): string {
  if (typeof value !== "string") {
    throw new RangeError(`DAVE ${name} must be a Discord snowflake string`);
  }

  parseSnowflake(value);
  return value;
}

function requireTransitionId(value: unknown): number {
  if (typeof value !== "number") {
    throw new RangeError("DAVE transition_id must be an unsigned 16-bit integer");
  }

  return validateTransitionId(value);
}

function validateTransitionId(value: number): number {
  if (!Number.isInteger(value) || value < 0 || value > UINT16_MAX) {
    throw new RangeError("DAVE transition_id must be an unsigned 16-bit integer");
  }

  return value;
}

function requireEpoch(value: unknown): bigint {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0
  ) {
    throw new RangeError("DAVE epoch must be a non-negative safe integer");
  }

  return BigInt(value);
}

function readUint16(input: Uint8Array, offset: number): number {
  return input[offset]! * 0x100 + input[offset + 1]!;
}

function isJsonInboundOpcode(opcode: number): boolean {
  return (
    opcode === SELECT_PROTOCOL_ACK_OPCODE ||
    opcode === CLIENTS_CONNECT_OPCODE ||
    opcode === CLIENT_DISCONNECT_OPCODE ||
    opcode === PREPARE_TRANSITION_OPCODE ||
    opcode === EXECUTE_TRANSITION_OPCODE ||
    opcode === PREPARE_EPOCH_OPCODE
  );
}

function isBinaryInboundOpcode(opcode: number): boolean {
  return (
    opcode === EXTERNAL_SENDER_OPCODE ||
    opcode === PROPOSALS_OPCODE ||
    opcode === ANNOUNCE_COMMIT_OPCODE ||
    opcode === WELCOME_OPCODE
  );
}
