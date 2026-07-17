import { parseSnowflake } from "../internal/discord/snowflake.js";
import type { VoiceEncryptionMode } from "../rtp/transport-cryptor.js";
import type { DaveProtocolVersion } from "../version.js";

const IDENTIFY_OPCODE = 0;
const SELECT_PROTOCOL_OPCODE = 1;
const HEARTBEAT_OPCODE = 3;
const SPEAKING_OPCODE = 5;
const RESUME_OPCODE = 7;

const SPEAKING_MICROPHONE_FLAG = 1 << 0;
const SPEAKING_SOUNDSHARE_FLAG = 1 << 1;
const SPEAKING_PRIORITY_FLAG = 1 << 2;

const NO_SEQUENCE_RECEIVED = -1;
const UINT32_MAX = 0xffff_ffff;

/** A Voice Gateway version 8 client command. */
export type VoiceGatewayClientCommand =
  | {
      readonly kind: "identify";
      readonly maxDaveProtocolVersion: DaveProtocolVersion;
      readonly selfUserId: string;
      readonly serverId: string;
      readonly sessionId: string;
      readonly token: string;
    }
  | {
      readonly address: string;
      readonly kind: "select_protocol";
      readonly mode: VoiceEncryptionMode;
      readonly port: number;
    }
  | {
      readonly kind: "resume";
      readonly sequenceAck?: number;
      readonly serverId: string;
      readonly sessionId: string;
      readonly token: string;
    }
  | {
      readonly kind: "heartbeat";
      readonly nonce: number;
      readonly sequenceAck?: number;
    }
  | {
      readonly delay?: number;
      readonly kind: "speaking";
      readonly microphone?: boolean;
      readonly priority?: boolean;
      readonly soundshare?: boolean;
      readonly ssrc: number;
    };

/** Returns a complete JSON message or throws `RangeError`. */
export function encodeVoiceGatewayClientMessage(
  command: VoiceGatewayClientCommand,
): string {
  switch (command.kind) {
    case "identify":
      return JSON.stringify({
        op: IDENTIFY_OPCODE,
        d: {
          server_id: requireSnowflake(command.serverId, "server_id"),
          user_id: requireSnowflake(command.selfUserId, "user_id"),
          session_id: requireCredential(command.sessionId, "session_id"),
          token: requireCredential(command.token, "token"),
          max_dave_protocol_version: requireProtocolVersion(
            command.maxDaveProtocolVersion,
          ),
        },
      });

    case "select_protocol":
      return JSON.stringify({
        op: SELECT_PROTOCOL_OPCODE,
        d: {
          protocol: "udp",
          data: {
            address: requireAddress(command.address),
            port: requirePort(command.port),
            mode: requireEncryptionMode(command.mode),
          },
        },
      });

    case "resume":
      return JSON.stringify({
        op: RESUME_OPCODE,
        d: {
          server_id: requireSnowflake(command.serverId, "server_id"),
          session_id: requireCredential(command.sessionId, "session_id"),
          token: requireCredential(command.token, "token"),
          seq_ack: requireSequenceAck(command.sequenceAck),
        },
      });

    case "heartbeat":
      return JSON.stringify({
        op: HEARTBEAT_OPCODE,
        d: {
          t: requireNonNegativeInteger(command.nonce, "heartbeat t"),
          seq_ack: requireSequenceAck(command.sequenceAck),
        },
      });

    case "speaking":
      return JSON.stringify({
        op: SPEAKING_OPCODE,
        d: {
          speaking: speakingFlags(command),
          delay: requireNonNegativeInteger(command.delay ?? 0, "delay"),
          ssrc: requireSsrc(command.ssrc),
        },
      });
  }
}

function requireAddress(value: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 255) {
    throw new RangeError(
      "Voice Gateway address must be a nonempty string no longer than 255 characters",
    );
  }

  return value;
}

function requirePort(value: number): number {
  if (!Number.isInteger(value) || value < 1 || value > 0xffff) {
    throw new RangeError(
      "Voice Gateway port must be an unsigned 16-bit integer greater than zero",
    );
  }

  return value;
}

function requireEncryptionMode(value: VoiceEncryptionMode): VoiceEncryptionMode {
  if (
    value !== "aead_aes256_gcm_rtpsize" &&
    value !== "aead_xchacha20_poly1305_rtpsize"
  ) {
    throw new RangeError("Voice Gateway encryption mode is unsupported");
  }

  return value;
}

function requireProtocolVersion(
  value: DaveProtocolVersion,
): DaveProtocolVersion {
  if (value !== 0 && value !== 1) {
    throw new RangeError(
      "Voice Gateway max_dave_protocol_version must be 0 or 1",
    );
  }

  return value;
}

function speakingFlags(command: {
  readonly microphone?: boolean;
  readonly priority?: boolean;
  readonly soundshare?: boolean;
}): number {
  return (
    (command.microphone === true ? SPEAKING_MICROPHONE_FLAG : 0) |
    (command.soundshare === true ? SPEAKING_SOUNDSHARE_FLAG : 0) |
    (command.priority === true ? SPEAKING_PRIORITY_FLAG : 0)
  );
}

function requireSnowflake(value: string, name: string): string {
  if (typeof value !== "string") {
    throw new RangeError(
      `Voice Gateway ${name} must be a Discord snowflake string`,
    );
  }

  try {
    parseSnowflake(value);
  } catch {
    throw new RangeError(
      `Voice Gateway ${name} must be a canonical Discord snowflake`,
    );
  }

  return value;
}

function requireCredential(value: string, name: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new RangeError(`Voice Gateway ${name} must be a nonempty string`);
  }

  return value;
}

function requireSequenceAck(value: number | undefined): number {
  if (value === undefined) {
    return NO_SEQUENCE_RECEIVED;
  }

  if (
    !Number.isSafeInteger(value) ||
    value < NO_SEQUENCE_RECEIVED
  ) {
    throw new RangeError(
      "Voice Gateway seq_ack must be -1 or a non-negative safe integer",
    );
  }

  return value;
}

function requireNonNegativeInteger(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(
      `Voice Gateway ${name} must be a non-negative safe integer`,
    );
  }

  return value;
}

function requireSsrc(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > UINT32_MAX) {
    throw new RangeError(
      "Voice Gateway ssrc must be an unsigned 32-bit integer",
    );
  }

  return value;
}
