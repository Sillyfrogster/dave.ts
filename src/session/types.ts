import type { DaveProtocolVersion } from "../version.js";

/** Both IDs must be canonical unsigned 64-bit decimal strings. */
export interface DaveSessionOptions {
  readonly groupId: string;
  readonly selfUserId: string;
}

/** A decoded Voice Gateway dispatch. Binary payloads exclude sequence and opcode bytes. */
export type DaveGatewayDispatch =
  | {
      readonly data: unknown;
      readonly encoding: "json";
      readonly opcode: number;
    }
  | {
      readonly encoding: "binary";
      readonly opcode: number;
      readonly payload: Uint8Array;
    };

/** A required gateway write. Binary payloads follow the opcode byte. */
export type DaveGatewayWrite =
  | {
      readonly data: {
        readonly transition_id: number;
      };
      readonly encoding: "json";
      readonly opcode: 23 | 31;
    }
  | {
      readonly encoding: "binary";
      readonly opcode: 26 | 28;
      readonly payload: Uint8Array;
    };

/** An unexpected discard fails the session closed. */
export type DaveControlNotice =
  | {
      readonly kind: "discarded";
      readonly opcode: number;
      readonly reason: "invalid" | "malformed" | "unexpected";
    }
  | {
      readonly kind: "recovered";
      readonly opcode: 29 | 30;
      readonly transitionId: number;
    };

export type DaveControlEffect =
  | {
      readonly kind: "send";
      readonly message: DaveGatewayWrite;
    }
  | {
      readonly kind: "notice";
      readonly notice: DaveControlNotice;
    };

/** Effects must be applied in order. */
export interface DaveControlResult {
  readonly effects: readonly DaveControlEffect[];
}

export type DaveOpusTransform =
  | {
      readonly direction: "send";
      readonly frame: Uint8Array;
    }
  | {
      readonly direction: "receive";
      readonly frame: Uint8Array;
      readonly senderId: string;
    };

export type DaveMediaDropReason =
  | "authentication_failed"
  | "closed"
  | "generation_too_far"
  | "malformed_frame"
  | "not_ready"
  | "replayed"
  | "unknown_sender";

export type DaveOpusResult =
  | {
      readonly frame: Uint8Array;
      readonly ok: true;
      readonly protection: "encrypted" | "passthrough";
    }
  | {
      readonly action: "drop";
      readonly ok: false;
      readonly reason: DaveMediaDropReason;
    };

/** Owns DAVE state for one media session. Calls to `handle` run in order. */
export interface DaveSession {
  readonly protocolVersion: DaveProtocolVersion | undefined;
  handle(dispatch: DaveGatewayDispatch): Promise<DaveControlResult>;
  transformOpus(request: DaveOpusTransform): DaveOpusResult;
  close(): Promise<void>;
}
