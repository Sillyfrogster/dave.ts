import { describe, expect, test } from "bun:test";

import { p256 } from "@noble/curves/nist.js";

import { DaveError } from "../../src/errors.js";
import { encodeMlsVector } from "../../src/internal/binary/mls-vector.js";
import type {
  MlsCommand,
  MlsEngine,
  MlsEngineFactory,
  MlsResult,
} from "../../src/internal/mls/engine.js";
import {
  encodeDaveExternalSender,
  type DaveExternalSender,
} from "../../src/internal/mls/external-sender.js";
import { ManualClock } from "../../src/internal/time/clock.js";
import { createDaveVoiceConnectionWithDependencies } from "../../src/voice/dave-voice-connection.js";

const CHANNEL_ID = "9001";
const SELF_ID = "1001";
const PEER_ID = "1002";
const EXTERNAL_PRIVATE_KEY = Uint8Array.from(
  { length: 32 },
  (_unused, index) => index + 1,
);
const EXTERNAL_SENDER: DaveExternalSender = {
  credentialIdentity: Uint8Array.of(7, 8, 9),
  signaturePublicKey: p256.getPublicKey(EXTERNAL_PRIVATE_KEY, false),
};

describe("DAVE Voice Gateway connection", () => {
  test("owns server envelopes, exact client frames, and sequence tracking", async () => {
    const engine = new ScriptedEngine();
    const sent: (string | Uint8Array)[] = [];
    const connection = await createTestConnection(engine, (message) => {
      sent.push(message);
    });

    try {
      engine.push(success({ kind: "key_package", message: Uint8Array.of(1, 2) }));
      const selected = await connection.handleGatewayMessage(
        JSON.stringify({
          d: { dave_protocol_version: 1 },
          op: 4,
          seq: 40,
        }),
      );
      expect(selected).toEqual({
        dispatch: {
          data: { dave_protocol_version: 1 },
          encoding: "json",
          opcode: 4,
        },
        notices: [],
      });
      expect(connection.lastSequence).toBe(40);
      expect(sent).toEqual([Uint8Array.of(26, 1, 2)]);

      engine.push(success({ kind: "none" }));
      const externalSender = encodeDaveExternalSender(EXTERNAL_SENDER);
      const externalSenderResult = await connection.handleGatewayMessage(
        serverBinary(41, 25, externalSender),
      );
      expect(externalSenderResult).toEqual({
        dispatch: {
          encoding: "binary",
          opcode: 25,
          payload: externalSender,
        },
        notices: [],
      });
      expect(connection.lastSequence).toBe(41);
      expect(sent).toEqual([Uint8Array.of(26, 1, 2)]);

      await connection.handleGatewayMessage(
        JSON.stringify({ d: { user_ids: [SELF_ID, PEER_ID] }, op: 11, seq: 42 }),
      );

      engine.push(
        success({
          kind: "commit",
          message: Uint8Array.of(3, 4),
          welcome: Uint8Array.of(5, 6),
        }),
      );
      await connection.handleGatewayMessage(
        serverBinary(
          43,
          27,
          appendProposalPayload(Uint8Array.of(8, 9)),
        ),
      );
      expect(sent).toEqual([
        Uint8Array.of(26, 1, 2),
        Uint8Array.of(28, 3, 4, 5, 6),
      ]);

      engine.push(
        success({
          kind: "epoch",
          snapshot: {
            epoch: 1n,
            members: [
              { baseSecret: new Uint8Array(16).fill(1), userId: SELF_ID },
              { baseSecret: new Uint8Array(16).fill(2), userId: PEER_ID },
            ],
          },
        }),
      );
      await connection.handleGatewayMessage(
        serverBinary(44, 29, transitionPayload(7, Uint8Array.of(3, 4))),
      );
      expect(sent).toEqual([
        Uint8Array.of(26, 1, 2),
        Uint8Array.of(28, 3, 4, 5, 6),
        JSON.stringify({ d: { transition_id: 7 }, op: 23 }),
      ]);
      expect(connection.lastSequence).toBe(44);
      expect(connection.protocolVersion).toBeUndefined();
      await connection.handleGatewayMessage(
        JSON.stringify({ d: { transition_id: 7 }, op: 22, seq: 45 }),
      );
      expect(connection.protocolVersion).toBe(1);
    } finally {
      await connection.close();
    }
  });

  test("does not process a later dispatch until the prior gateway write completes", async () => {
    const engine = new ScriptedEngine();
    const writeStarted = Promise.withResolvers<void>();
    const releaseWrite = Promise.withResolvers<void>();
    const connection = await createTestConnection(engine, async (message) => {
      expect(message).toEqual(Uint8Array.of(28, 3, 4, 5));
      writeStarted.resolve();
      await releaseWrite.promise;
    });

    try {
      engine.push(
        success({
          kind: "commit",
          message: Uint8Array.of(3, 4),
          welcome: Uint8Array.of(5),
        }),
      );
      const proposals = connection.handleGatewayMessage(
        serverBinary(10, 27, appendProposalPayload(Uint8Array.of(8))),
      );
      await writeStarted.promise;

      let laterFinished = false;
      const later = connection
        .handleGatewayMessage(JSON.stringify({ d: {}, op: 99, seq: 11 }))
        .then(() => {
          laterFinished = true;
        });
      await Promise.resolve();
      expect(laterFinished).toBeFalse();
      expect(connection.lastSequence).toBe(11);

      releaseWrite.resolve();
      await proposals;
      await later;
      expect(laterFinished).toBeTrue();
    } finally {
      releaseWrite.resolve();
      await connection.close();
    }
  });

  test("fails closed when a required gateway write fails", async () => {
    const engine = new ScriptedEngine();
    const connection = await createTestConnection(engine, () => {
      throw new Error("socket closed");
    });

    engine.push(success({ kind: "key_package", message: Uint8Array.of(1) }));
    try {
      await connection.handleGatewayMessage(
        JSON.stringify({ d: { dave_protocol_version: 1 }, op: 4, seq: 1 }),
      );
      throw new Error("expected the gateway write to fail");
    } catch (error) {
      expect(error).toBeInstanceOf(DaveError);
      expect((error as DaveError).code).toBe("gateway_write_failed");
    }

    expect(engine.closed).toBeTrue();
    await expect(
      connection.handleGatewayMessage(
        JSON.stringify({ d: {}, op: 99, seq: 3 }),
      ),
    ).rejects.toMatchObject({ code: "invalid_state" });
    await connection.close();
  });
});

class ScriptedEngine implements MlsEngine {
  readonly commands: MlsCommand[] = [];
  closed = false;
  readonly #responses: MlsResult[] = [];

  push(response: MlsResult): void {
    this.#responses.push(response);
  }

  async advance(command: MlsCommand): Promise<MlsResult> {
    this.commands.push(command);
    return this.#responses.shift() ?? { ok: false, reason: "unexpected" };
  }

  close(): void {
    this.closed = true;
  }
}

async function createTestConnection(
  engine: ScriptedEngine,
  sendGatewayMessage: (message: string | Uint8Array) => void | Promise<void>,
) {
  const engineFactory: MlsEngineFactory = async (options) => {
    expect(options).toEqual({ groupId: CHANNEL_ID, selfUserId: SELF_ID });
    return engine;
  };
  return createDaveVoiceConnectionWithDependencies(
    { channelId: CHANNEL_ID, selfUserId: SELF_ID, sendGatewayMessage },
    { clock: new ManualClock(), engineFactory },
  );
}

function success(output: Extract<MlsResult, { ok: true }>["output"]): MlsResult {
  return { ok: true, output };
}

function serverBinary(
  sequence: number,
  opcode: number,
  payload: Uint8Array,
): Uint8Array {
  const message = new Uint8Array(3 + payload.byteLength);
  new DataView(message.buffer).setUint16(0, sequence);
  message[2] = opcode;
  message.set(payload, 3);
  return message;
}

function appendProposalPayload(messages: Uint8Array): Uint8Array {
  const vector = encodeMlsVector(messages);
  const payload = new Uint8Array(1 + vector.byteLength);
  payload[0] = 0;
  payload.set(vector, 1);
  return payload;
}

function transitionPayload(
  transitionId: number,
  message: Uint8Array,
): Uint8Array {
  const payload = new Uint8Array(2 + message.byteLength);
  new DataView(payload.buffer).setUint16(0, transitionId);
  payload.set(message, 2);
  return payload;
}
