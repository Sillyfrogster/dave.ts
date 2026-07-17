import type {
  DaveControlNotice,
  DaveGatewayDispatch,
  DaveOpusResult,
  DaveOpusTransform,
} from "../session/types.js";
import type { DaveProtocolVersion } from "../version.js";

export type DaveVoiceGatewayMessage = string | ArrayBuffer | Uint8Array;

export type DaveVoiceGatewayWrite = string | Uint8Array;

/**
 * `sendGatewayMessage` writes one complete WebSocket message. A rejected
 * write fails the connection closed.
 */
export interface DaveVoiceConnectionOptions {
  readonly channelId: string;
  readonly selfUserId: string;
  readonly sendGatewayMessage: (
    message: DaveVoiceGatewayWrite,
  ) => void | PromiseLike<void>;
}

/** A processed message and any DAVE notices it produced. */
export interface DaveVoiceConnectionResult {
  readonly dispatch: DaveGatewayDispatch;
  readonly notices: readonly DaveControlNotice[];
}

/** Owns DAVE framing and state for one voice connection. Messages run in order. */
export interface DaveVoiceConnection {
  readonly protocolVersion: DaveProtocolVersion | undefined;
  readonly lastSequence: number | undefined;
  handleGatewayMessage(
    message: DaveVoiceGatewayMessage,
  ): Promise<DaveVoiceConnectionResult>;
  transformOpus(request: DaveOpusTransform): DaveOpusResult;
  close(): Promise<void>;
}
