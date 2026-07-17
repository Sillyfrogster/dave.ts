import { DaveError } from "../errors.js";
import {
  createDaveSession,
  createDaveSessionWithDependencies,
  type DaveSessionDependencies,
} from "../session/dave-session.js";
import type {
  DaveControlNotice,
  DaveGatewayDispatch,
  DaveGatewayWrite,
  DaveOpusResult,
  DaveOpusTransform,
  DaveSession,
} from "../session/types.js";
import type {
  DaveVoiceConnection,
  DaveVoiceConnectionOptions,
  DaveVoiceConnectionResult,
  DaveVoiceGatewayMessage,
  DaveVoiceGatewayWrite,
} from "./types.js";
import type { DaveProtocolVersion } from "../version.js";

const UINT8_MAX = 0xff;
const UINT16_MAX = 0xffff;

interface DecodedVoiceGatewayMessage {
  readonly dispatch: DaveGatewayDispatch;
  readonly sequence: number | undefined;
}

/** Adds DAVE to a Voice Gateway connection. */
export async function createDaveVoiceConnection(
  options: DaveVoiceConnectionOptions,
): Promise<DaveVoiceConnection> {
  const snapshot = validateConnectionOptions(options);
  const session = await createDaveSession(snapshot.session);
  return new DaveVoiceConnectionImpl(session, snapshot.sendGatewayMessage);
}

/** @internal */
export async function createDaveVoiceConnectionWithDependencies(
  options: DaveVoiceConnectionOptions,
  dependencies: DaveSessionDependencies,
): Promise<DaveVoiceConnection> {
  const snapshot = validateConnectionOptions(options);
  const session = await createDaveSessionWithDependencies(
    snapshot.session,
    dependencies,
  );
  return new DaveVoiceConnectionImpl(session, snapshot.sendGatewayMessage);
}

class DaveVoiceConnectionImpl implements DaveVoiceConnection {
  readonly #sendGatewayMessage: (
    message: DaveVoiceGatewayWrite,
  ) => void | PromiseLike<void>;
  readonly #session: DaveSession;

  #closePromise: Promise<void> | undefined;
  #closing = false;
  #failed = false;
  #lastSequence: number | undefined;
  #tail: Promise<void> = Promise.resolve();

  constructor(
    session: DaveSession,
    sendGatewayMessage: (
      message: DaveVoiceGatewayWrite,
    ) => void | PromiseLike<void>,
  ) {
    this.#session = session;
    this.#sendGatewayMessage = sendGatewayMessage;
  }

  get lastSequence(): number | undefined {
    return this.#lastSequence;
  }

  get protocolVersion(): DaveProtocolVersion | undefined {
    return this.#session.protocolVersion;
  }

  handleGatewayMessage(
    message: DaveVoiceGatewayMessage,
  ): Promise<DaveVoiceConnectionResult> {
    if (this.#closing) {
      return Promise.reject(closedError());
    }
    if (this.#failed) {
      return Promise.reject(failedError());
    }

    let decoded: DecodedVoiceGatewayMessage;
    try {
      decoded = decodeVoiceGatewayMessage(message);
      if (decoded.sequence !== undefined) {
        this.#lastSequence = decoded.sequence;
      }
    } catch (cause) {
      return Promise.reject(
        new DaveError(
          "invalid_gateway_message",
          "Could not decode the Voice Gateway WebSocket message",
          { cause },
        ),
      );
    }

    return this.#enqueue(() => this.#handleDecodedMessage(decoded));
  }

  transformOpus(request: DaveOpusTransform): DaveOpusResult {
    if (this.#closing || this.#failed) {
      return { action: "drop", ok: false, reason: "closed" };
    }
    return this.#session.transformOpus(request);
  }

  close(): Promise<void> {
    if (this.#closePromise !== undefined) {
      return this.#closePromise;
    }

    this.#closing = true;
    const close = this.#tail.then(
      () => this.#session.close(),
      () => this.#session.close(),
    );
    this.#tail = close;
    this.#closePromise = close;
    return close;
  }

  async #handleDecodedMessage(
    decoded: DecodedVoiceGatewayMessage,
  ): Promise<DaveVoiceConnectionResult> {
    const control = await this.#session.handle(decoded.dispatch);
    const notices: DaveControlNotice[] = [];

    for (const effect of control.effects) {
      if (effect.kind === "notice") {
        notices.push(effect.notice);
        if (
          effect.notice.kind === "discarded" &&
          effect.notice.reason === "unexpected"
        ) {
          this.#failed = true;
        }
        continue;
      }

      try {
        await this.#sendGatewayMessage(encodeVoiceGatewayWrite(effect.message));
      } catch (cause) {
        this.#failed = true;
        await this.#session.close();
        throw new DaveError(
          "gateway_write_failed",
          `Could not write DAVE Voice Gateway opcode ${effect.message.opcode}`,
          { cause },
        );
      }
    }

    return { dispatch: decoded.dispatch, notices };
  }

  #enqueue(
    task: () => Promise<DaveVoiceConnectionResult>,
  ): Promise<DaveVoiceConnectionResult> {
    const operation = this.#tail.then(task, task);
    this.#tail = operation.then(
      () => undefined,
      () => undefined,
    );
    return operation;
  }
}

/** Discord uses the voice channel snowflake as the MLS group ID. */
function validateConnectionOptions(options: DaveVoiceConnectionOptions): {
  readonly sendGatewayMessage: (
    message: DaveVoiceGatewayWrite,
  ) => void | PromiseLike<void>;
  readonly session: {
    readonly groupId: string;
    readonly selfUserId: string;
  };
} {
  if (typeof options.sendGatewayMessage !== "function") {
    throw new DaveError(
      "invalid_configuration",
      "DAVE sendGatewayMessage must be a function",
    );
  }

  return {
    sendGatewayMessage: options.sendGatewayMessage,
    session: { groupId: options.channelId, selfUserId: options.selfUserId },
  };
}

function decodeVoiceGatewayMessage(
  message: DaveVoiceGatewayMessage,
): DecodedVoiceGatewayMessage {
  if (typeof message === "string") {
    return decodeJsonVoiceGatewayMessage(message);
  }

  const input =
    message instanceof Uint8Array
      ? Uint8Array.from(message)
      : new Uint8Array(message.slice(0));
  if (input.byteLength < 3) {
    throw new RangeError("Voice Gateway binary message is truncated");
  }

  const sequence = input[0]! * 0x100 + input[1]!;
  return {
    dispatch: {
      encoding: "binary",
      opcode: input[2]!,
      payload: input.slice(3),
    },
    sequence,
  };
}

function decodeJsonVoiceGatewayMessage(
  message: string,
): DecodedVoiceGatewayMessage {
  const parsed: unknown = JSON.parse(message);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new RangeError("Voice Gateway JSON message must contain an object");
  }

  const envelope = parsed as Record<string, unknown>;
  const opcode = requireInteger(envelope.op, "opcode", UINT8_MAX);
  const sequence =
    envelope.seq === undefined
      ? undefined
      : requireInteger(envelope.seq, "sequence", UINT16_MAX);

  return {
    dispatch: {
      data: envelope.d,
      encoding: "json",
      opcode,
    },
    sequence,
  };
}

function requireInteger(value: unknown, name: string, maximum: number): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > maximum
  ) {
    throw new RangeError(
      `Voice Gateway ${name} must be an unsigned integer no greater than ${maximum}`,
    );
  }
  return value;
}

function encodeVoiceGatewayWrite(write: DaveGatewayWrite): DaveVoiceGatewayWrite {
  if (write.encoding === "json") {
    return JSON.stringify({ d: write.data, op: write.opcode });
  }

  const message = new Uint8Array(1 + write.payload.byteLength);
  message[0] = write.opcode;
  message.set(write.payload, 1);
  return message;
}

function closedError(): DaveError {
  return new DaveError("closed", "The DAVE voice connection is closed");
}

function failedError(): DaveError {
  return new DaveError(
    "invalid_state",
    "The DAVE voice connection failed closed",
  );
}
