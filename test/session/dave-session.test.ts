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
import { createDaveSessionWithDependencies } from "../../src/session/dave-session.js";

const GROUP_ID = "9001";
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

describe("DAVE session", () => {
  test("orchestrates KeyPackage, proposal, epoch readiness, and Execute", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      engine.push(success({ kind: "key_package", message: Uint8Array.of(1, 2) }));
      expect(
        await session.handle({
          data: { dave_protocol_version: 1 },
          encoding: "json",
          opcode: 4,
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              encoding: "binary",
              opcode: 26,
              payload: Uint8Array.of(1, 2),
            },
          },
        ],
      });

      engine.push(success({ kind: "none" }));
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 25,
          payload: encodeDaveExternalSender(EXTERNAL_SENDER),
        }),
      ).toEqual({ effects: [] });

      await session.handle({
        data: { user_ids: [SELF_ID, PEER_ID] },
        encoding: "json",
        opcode: 11,
      });

      engine.push(
        success({
          kind: "commit",
          message: Uint8Array.of(3, 4),
          welcome: Uint8Array.of(5),
        }),
      );
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 27,
          payload: appendProposalPayload(Uint8Array.of(8, 9)),
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              encoding: "binary",
              opcode: 28,
              payload: Uint8Array.of(3, 4, 5),
            },
          },
        ],
      });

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
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 29,
          payload: transitionPayload(7, Uint8Array.of(3, 4)),
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              data: { transition_id: 7 },
              encoding: "json",
              opcode: 23,
            },
          },
        ],
      });
      expect(
        session.transformOpus({
          direction: "send",
          frame: Uint8Array.of(1, 2, 3, 4),
        }),
      ).toEqual({ action: "drop", ok: false, reason: "not_ready" });
      expect(session.protocolVersion).toBeUndefined();

      await session.handle({
        data: { transition_id: 7 },
        encoding: "json",
        opcode: 22,
      });
      expect(session.protocolVersion).toBe(1);
      const encrypted = session.transformOpus({
        direction: "send",
        frame: Uint8Array.of(1, 2, 3, 4),
      });
      expect(encrypted.ok).toBeTrue();
      if (encrypted.ok) {
        expect(encrypted.protection).toBe("encrypted");
        expect(encrypted.frame).not.toEqual(Uint8Array.of(1, 2, 3, 4));
      }

      expect(engine.commands.map((command) => command.kind)).toEqual([
        "reinit",
        "set_external_sender",
        "append_proposals",
        "apply_commit",
      ]);
      expect(engine.commands[2]).toMatchObject({
        expectedMemberIds: [SELF_ID, PEER_ID],
      });
    } finally {
      await session.close();
    }
  });

  test("signals invalid Commit, re-adds itself, and reports ordered recovery", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      engine.push(success({ kind: "key_package", message: Uint8Array.of(1) }));
      await session.handle({
        data: { dave_protocol_version: 1 },
        encoding: "json",
        opcode: 4,
      });
      engine.push(success({ kind: "none" }));
      await session.handle({
        encoding: "binary",
        opcode: 25,
        payload: encodeDaveExternalSender(EXTERNAL_SENDER),
      });

      engine.push({ ok: false, reason: "invalid" });
      engine.push(success({ kind: "key_package", message: Uint8Array.of(9) }));
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 29,
          payload: transitionPayload(42, Uint8Array.of(6)),
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              data: { transition_id: 42 },
              encoding: "json",
              opcode: 31,
            },
          },
          {
            kind: "send",
            message: {
              encoding: "binary",
              opcode: 26,
              payload: Uint8Array.of(9),
            },
          },
          {
            kind: "notice",
            notice: {
              kind: "recovered",
              opcode: 29,
              transitionId: 42,
            },
          },
        ],
      });
      expect(engine.commands.map((command) => command.kind)).toEqual([
        "reinit",
        "set_external_sender",
        "apply_commit",
        "reinit",
      ]);
    } finally {
      await session.close();
    }
  });

  test("recovers an invalid Welcome with opcode 31 before a fresh KeyPackage", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      engine.push(success({ kind: "key_package", message: Uint8Array.of(1) }));
      await session.handle({
        data: { dave_protocol_version: 1 },
        encoding: "json",
        opcode: 4,
      });
      engine.push(success({ kind: "none" }));
      await session.handle({
        encoding: "binary",
        opcode: 25,
        payload: encodeDaveExternalSender(EXTERNAL_SENDER),
      });

      engine.push({ ok: false, reason: "malformed" });
      engine.push(success({ kind: "key_package", message: Uint8Array.of(2) }));
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 30,
          payload: transitionPayload(5, Uint8Array.of(7)),
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              data: { transition_id: 5 },
              encoding: "json",
              opcode: 31,
            },
          },
          {
            kind: "send",
            message: {
              encoding: "binary",
              opcode: 26,
              payload: Uint8Array.of(2),
            },
          },
          {
            kind: "notice",
            notice: {
              kind: "recovered",
              opcode: 30,
              transitionId: 5,
            },
          },
        ],
      });
    } finally {
      await session.close();
    }
  });

  test("recovers transition messages with an empty MLS body", async () => {
    const cases = [
      [29, "apply_commit"],
      [30, "join_welcome"],
    ] as const;

    for (const [opcode, commandKind] of cases) {
      const engine = new ScriptedEngine();
      const session = await createTestSession(engine);

      try {
        engine.push(success({ kind: "key_package", message: Uint8Array.of(1) }));
        await session.handle({
          data: { dave_protocol_version: 1 },
          encoding: "json",
          opcode: 4,
        });
        engine.push(success({ kind: "none" }));
        await session.handle({
          encoding: "binary",
          opcode: 25,
          payload: encodeDaveExternalSender(EXTERNAL_SENDER),
        });

        engine.push({ ok: false, reason: "malformed" });
        engine.push(success({ kind: "key_package", message: Uint8Array.of(2) }));
        expect(
          await session.handle({
            encoding: "binary",
            opcode,
            payload: transitionPayload(0x1234, new Uint8Array()),
          }),
        ).toEqual({
          effects: [
            {
              kind: "send",
              message: {
                data: { transition_id: 0x1234 },
                encoding: "json",
                opcode: 31,
              },
            },
            {
              kind: "send",
              message: {
                encoding: "binary",
                opcode: 26,
                payload: Uint8Array.of(2),
              },
            },
            {
              kind: "notice",
              notice: {
                kind: "recovered",
                opcode,
                transitionId: 0x1234,
              },
            },
          ],
        });
        expect(engine.commands.at(-2)?.kind).toBe(commandKind);
        expect(engine.commands.at(-1)?.kind).toBe("reinit");
      } finally {
        await session.close();
      }
    }
  });

  test("publishes a KeyPackage on selection and reinitializes for epoch one", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      engine.push(success({ kind: "key_package", message: Uint8Array.of(1) }));
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 25,
          payload: encodeDaveExternalSender(EXTERNAL_SENDER),
        }),
      ).toEqual({ effects: [] });
      expect(
        await session.handle({
          data: { dave_protocol_version: 1 },
          encoding: "json",
          opcode: 4,
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              encoding: "binary",
              opcode: 26,
              payload: Uint8Array.of(1),
            },
          },
        ],
      });

      engine.push(success({ kind: "key_package", message: Uint8Array.of(2) }));
      expect(
        await session.handle({
          data: { epoch: 1, protocol_version: 1 },
          encoding: "json",
          opcode: 24,
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              encoding: "binary",
              opcode: 26,
              payload: Uint8Array.of(2),
            },
          },
        ],
      });
      expect(engine.commands.map((command) => command.kind)).toEqual([
        "reinit",
        "reinit",
      ]);
    } finally {
      await session.close();
    }
  });

  test("prepares protocol transitions and executes transition zero immediately", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      engine.push(
        success({
          kind: "epoch",
          snapshot: {
            epoch: 1n,
            members: [
              { baseSecret: new Uint8Array(16).fill(1), userId: SELF_ID },
            ],
          },
        }),
      );
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 29,
          payload: transitionPayload(0, Uint8Array.of(4)),
        }),
      ).toEqual({ effects: [] });
      expect(
        session.transformOpus({
          direction: "send",
          frame: Uint8Array.of(1, 2, 3),
        }).ok,
      ).toBeTrue();

      expect(
        await session.handle({
          data: { protocol_version: 0, transition_id: 9 },
          encoding: "json",
          opcode: 21,
        }),
      ).toEqual({
        effects: [
          {
            kind: "send",
            message: {
              data: { transition_id: 9 },
              encoding: "json",
              opcode: 23,
            },
          },
        ],
      });
      const beforeDowngrade = session.transformOpus({
        direction: "send",
        frame: Uint8Array.of(4, 5, 6),
      });
      expect(beforeDowngrade.ok && beforeDowngrade.protection).toBe("encrypted");
      await session.handle({
        data: { transition_id: 9 },
        encoding: "json",
        opcode: 22,
      });
      expect(
        session.transformOpus({
          direction: "send",
          frame: Uint8Array.of(4, 5, 6),
        }),
      ).toEqual({
        frame: Uint8Array.of(4, 5, 6),
        ok: true,
        protection: "passthrough",
      });

      expect(
        await session.handle({
          data: { protocol_version: 1, transition_id: 10 },
          encoding: "json",
          opcode: 21,
        }),
      ).toMatchObject({
        effects: [{ kind: "send", message: { opcode: 23 } }],
      });
      await session.handle({
        data: { transition_id: 999 },
        encoding: "json",
        opcode: 22,
      });
      const afterUnknownExecute = session.transformOpus({
        direction: "send",
        frame: Uint8Array.of(7, 8, 9),
      });
      expect(
        afterUnknownExecute.ok && afterUnknownExecute.protection,
      ).toBe("passthrough");
      await session.handle({
        data: { transition_id: 10 },
        encoding: "json",
        opcode: 22,
      });
      const afterUpgrade = session.transformOpus({
        direction: "send",
        frame: Uint8Array.of(7, 8, 9),
      });
      expect(afterUpgrade.ok && afterUpgrade.protection).toBe("encrypted");
    } finally {
      await session.close();
    }
  });

  test("enables protocol-zero passthrough and ignores irrelevant opcodes", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      expect(
        await session.handle({
          data: { dave_protocol_version: 0 },
          encoding: "json",
          opcode: 4,
        }),
      ).toEqual({ effects: [] });
      expect(
        session.transformOpus({
          direction: "send",
          frame: Uint8Array.of(1, 2, 3),
        }),
      ).toEqual({
        frame: Uint8Array.of(1, 2, 3),
        ok: true,
        protection: "passthrough",
      });
      expect(
        await session.handle({ data: {}, encoding: "json", opcode: 99 }),
      ).toEqual({ effects: [] });
      expect(engine.commands).toEqual([]);
    } finally {
      await session.close();
    }
  });

  test("turns malformed relevant dispatches into notices", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 29,
          payload: Uint8Array.of(0),
        }),
      ).toEqual({
        effects: [
          {
            kind: "notice",
            notice: { kind: "discarded", opcode: 29, reason: "malformed" },
          },
        ],
      });
      expect(engine.commands).toEqual([]);
    } finally {
      await session.close();
    }
  });

  test("fails closed after an unexpected engine result", async () => {
    const engine = new ScriptedEngine();
    const session = await createTestSession(engine);

    try {
      engine.push({ ok: false, reason: "unexpected" });
      expect(
        await session.handle({
          encoding: "binary",
          opcode: 27,
          payload: appendProposalPayload(Uint8Array.of(1)),
        }),
      ).toEqual({
        effects: [
          {
            kind: "notice",
            notice: { kind: "discarded", opcode: 27, reason: "unexpected" },
          },
        ],
      });
      expect(engine.closed).toBeTrue();
      expect(
        session.transformOpus({
          direction: "send",
          frame: Uint8Array.of(1),
        }),
      ).toEqual({ action: "drop", ok: false, reason: "closed" });

      try {
        await session.handle({ data: {}, encoding: "json", opcode: 99 });
        throw new Error("expected a failed session to reject new work");
      } catch (error) {
        expect(error).toBeInstanceOf(DaveError);
        expect((error as DaveError).code).toBe("invalid_state");
      }
    } finally {
      await session.close();
    }
  });

});

class ScriptedEngine implements MlsEngine {
  readonly commands: MlsCommand[] = [];
  closed = false;
  readonly #responses: (MlsResult | Promise<MlsResult>)[] = [];

  push(response: MlsResult | Promise<MlsResult>): void {
    this.#responses.push(response);
  }

  async advance(command: MlsCommand): Promise<MlsResult> {
    this.commands.push(command);
    const response = this.#responses.shift();
    return response ?? { ok: false, reason: "unexpected" };
  }

  close(): void {
    this.closed = true;
  }
}

async function createTestSession(engine: ScriptedEngine) {
  const factory: MlsEngineFactory = async () => engine;
  return createDaveSessionWithDependencies(
    { groupId: GROUP_ID, selfUserId: SELF_ID },
    { clock: new ManualClock(), engineFactory: factory },
  );
}

function success(output: Extract<MlsResult, { ok: true }>["output"]): MlsResult {
  return { ok: true, output };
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
