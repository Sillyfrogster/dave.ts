import { describe, expect, test } from "bun:test";

import { p256 } from "@noble/curves/nist.js";

import { encodeMlsVector } from "../../src/internal/binary/mls-vector.js";
import {
  decodeDaveGatewayDispatch,
  encodeDaveGatewayWrite,
  type DaveGatewayControlEvent,
} from "../../src/internal/control/gateway-codec.js";
import {
  encodeDaveExternalSender,
  type DaveExternalSender,
} from "../../src/internal/mls/external-sender.js";
import type { DaveGatewayDispatch } from "../../src/session/types.js";

const MAX_MLS_CONTROL_BYTES = 1024 * 1024;
const PRIVATE_KEY = Uint8Array.from({ length: 32 }, () => 7);
const EXTERNAL_SENDER: DaveExternalSender = {
  credentialIdentity: Uint8Array.of(1, 2, 3, 4),
  signaturePublicKey: p256.getPublicKey(PRIVATE_KEY, false),
};

describe("DAVE Voice Gateway JSON control codec", () => {
  test("decodes every relevant JSON opcode into a semantic event", () => {
    const cases: readonly [DaveGatewayDispatch, DaveGatewayControlEvent][] = [
      [
        {
          data: { dave_protocol_version: 1, unrelated: true },
          encoding: "json",
          opcode: 4,
        },
        { kind: "protocol_selected", protocolVersion: 1 },
      ],
      [
        {
          data: { user_ids: ["0", "18446744073709551615"] },
          encoding: "json",
          opcode: 11,
        },
        {
          kind: "clients_connected",
          userIds: ["0", "18446744073709551615"],
        },
      ],
      [
        {
          data: { user_id: "123" },
          encoding: "json",
          opcode: 13,
        },
        { kind: "client_disconnected", userId: "123" },
      ],
      [
        {
          data: { protocol_version: 0, transition_id: 0xffff },
          encoding: "json",
          opcode: 21,
        },
        {
          kind: "prepare_transition",
          protocolVersion: 0,
          transitionId: 0xffff,
        },
      ],
      [
        {
          data: { transition_id: 42 },
          encoding: "json",
          opcode: 22,
        },
        { kind: "execute_transition", transitionId: 42 },
      ],
      [
        {
          data: { epoch: Number.MAX_SAFE_INTEGER, protocol_version: 1 },
          encoding: "json",
          opcode: 24,
        },
        {
          epoch: BigInt(Number.MAX_SAFE_INTEGER),
          kind: "prepare_epoch",
          protocolVersion: 1,
        },
      ],
    ];

    for (const [dispatch, expected] of cases) {
      expect(decodeDaveGatewayDispatch(dispatch)).toEqual(expected);
    }
  });

  test("rejects malformed JSON data", () => {
    const cases = [
      [{ data: null, encoding: "json", opcode: 4 }, "data must be an object"],
      [
        {
          data: { dave_protocol_version: 2 },
          encoding: "json",
          opcode: 4,
        },
        "protocol version 0 or 1",
      ],
      [
        { data: { user_ids: [] }, encoding: "json", opcode: 11 },
        "supported range",
      ],
      [
        { data: { user_ids: ["1", "1"] }, encoding: "json", opcode: 11 },
        "duplicate user ID",
      ],
      [
        { data: { user_id: "01" }, encoding: "json", opcode: 13 },
        "canonical unsigned decimal string",
      ],
      [
        {
          data: { protocol_version: 1, transition_id: -1 },
          encoding: "json",
          opcode: 21,
        },
        "unsigned 16-bit integer",
      ],
      [
        {
          data: { transition_id: 0x1_0000 },
          encoding: "json",
          opcode: 22,
        },
        "unsigned 16-bit integer",
      ],
      [
        {
          data: { epoch: Number.MAX_SAFE_INTEGER + 1, protocol_version: 1 },
          encoding: "json",
          opcode: 24,
        },
        "non-negative safe integer",
      ],
    ] satisfies readonly [DaveGatewayDispatch, string][];

    for (const [dispatch, message] of cases) {
      expect(() => decodeDaveGatewayDispatch(dispatch)).toThrow(message);
    }
  });

  test("ignores irrelevant opcodes and rejects a relevant encoding mismatch", () => {
    expect(
      decodeDaveGatewayDispatch({ data: {}, encoding: "json", opcode: 20 }),
    ).toBeUndefined();
    expect(
      decodeDaveGatewayDispatch({
        encoding: "binary",
        opcode: 20,
        payload: new Uint8Array(),
      }),
    ).toBeUndefined();

    expect(() =>
      decodeDaveGatewayDispatch({
        encoding: "binary",
        opcode: 4,
        payload: new Uint8Array(),
      }),
    ).toThrow("requires JSON");
    expect(() =>
      decodeDaveGatewayDispatch({ data: {}, encoding: "json", opcode: 25 }),
    ).toThrow("requires binary");
  });
});

describe("DAVE Voice Gateway binary control codec", () => {
  test("decodes and owns the opcode 25 ExternalSender", () => {
    const payload = encodeDaveExternalSender(EXTERNAL_SENDER);
    const event = decodeDaveGatewayDispatch({
      encoding: "binary",
      opcode: 25,
      payload,
    });
    expect(event).toEqual({
      externalSender: EXTERNAL_SENDER,
      kind: "external_sender",
    });

    payload.fill(0);
    expect(event).toEqual({
      externalSender: EXTERNAL_SENDER,
      kind: "external_sender",
    });
  });

  test("decodes an owned concatenated append-proposal block", () => {
    const proposalMessages = Uint8Array.of(0, 1, 2, 3, 4, 5);
    const payload = encodeProposalsPayload(0, proposalMessages);
    const event = decodeDaveGatewayDispatch({
      encoding: "binary",
      opcode: 27,
      payload,
    });
    expect(event).toEqual({
      kind: "append_proposals",
      proposalMessages,
    });

    payload.fill(0xff);
    expect(event).toEqual({
      kind: "append_proposals",
      proposalMessages,
    });
  });

  test("decodes canonical owned revoke HashReferences", () => {
    const references = [
      Uint8Array.from({ length: 32 }, (_unused, index) => index),
      Uint8Array.from({ length: 32 }, (_unused, index) => 0xff - index),
    ];
    const payload = encodeRevokePayload(references);
    const event = decodeDaveGatewayDispatch({
      encoding: "binary",
      opcode: 27,
      payload,
    });
    expect(event).toEqual({ kind: "revoke_proposals", references });

    payload.fill(0);
    expect(event).toEqual({ kind: "revoke_proposals", references });
  });

  test("rejects malformed opcode 27 payloads", () => {
    const cases: readonly [Uint8Array, string][] = [
      [Uint8Array.of(), "truncated"],
      [Uint8Array.of(0), "truncated"],
      [Uint8Array.of(2, 0), "operation is unsupported"],
      [Uint8Array.of(0, 0x40, 0x01, 0xaa), "not canonically encoded"],
      [Uint8Array.of(0, 0, 0xaa), "trailing data"],
      [
        Uint8Array.of(0, 0x80, 0x10, 0x00, 0x01),
        "configured byte limit",
      ],
    ];

    for (const [payload, message] of cases) {
      expect(() =>
        decodeDaveGatewayDispatch({ encoding: "binary", opcode: 27, payload }),
      ).toThrow(message);
    }
  });

  test("decodes transition payloads and snapshots their MLS bytes", () => {
    const cases = [
      [29, "announce_commit"],
      [30, "welcome"],
    ] as const;

    for (const [opcode, kind] of cases) {
      const payload = Uint8Array.of(0x12, 0x34, 9, 8, 7);
      const event = decodeDaveGatewayDispatch({
        encoding: "binary",
        opcode,
        payload,
      });
      const expected =
        kind === "announce_commit"
          ? {
              commitMessage: Uint8Array.of(9, 8, 7),
              kind,
              transitionId: 0x1234,
            }
          : {
              kind,
              transitionId: 0x1234,
              welcome: Uint8Array.of(9, 8, 7),
            };
      expect(event).toEqual(expected);

      payload.fill(0);
      expect(event).toEqual(expected);
    }
  });

  test("bounds binary payloads before retaining them", () => {
    expect(() =>
      decodeDaveGatewayDispatch({
        encoding: "binary",
        opcode: 29,
        payload: new Uint8Array(MAX_MLS_CONTROL_BYTES + 1),
      }),
    ).toThrow("configured byte limit");
  });
});

describe("DAVE Voice Gateway outbound control codec", () => {
  test("encodes JSON transition writes", () => {
    expect(
      encodeDaveGatewayWrite({
        kind: "ready_for_transition",
        transitionId: 10,
      }),
    ).toEqual({
      data: { transition_id: 10 },
      encoding: "json",
      opcode: 23,
    });
    expect(
      encodeDaveGatewayWrite({
        kind: "invalid_commit_welcome",
        transitionId: 11,
      }),
    ).toEqual({
      data: { transition_id: 11 },
      encoding: "json",
      opcode: 31,
    });
  });

  test("encodes an owned opcode 26 KeyPackage payload", () => {
    const keyPackageMessage = Uint8Array.of(1, 2, 3);
    const write = encodeDaveGatewayWrite({
      keyPackageMessage,
      kind: "key_package",
    });
    expect(write).toEqual({
      encoding: "binary",
      opcode: 26,
      payload: Uint8Array.of(1, 2, 3),
    });

    keyPackageMessage.fill(0);
    expect(write).toEqual({
      encoding: "binary",
      opcode: 26,
      payload: Uint8Array.of(1, 2, 3),
    });
  });

  test("concatenates a Commit and optional bare Welcome for opcode 28", () => {
    const commitMessage = Uint8Array.of(1, 2, 3);
    const welcome = Uint8Array.of(4, 5);
    const withWelcome = encodeDaveGatewayWrite({
      commitMessage,
      kind: "commit_welcome",
      welcome,
    });
    const withoutWelcome = encodeDaveGatewayWrite({
      commitMessage,
      kind: "commit_welcome",
    });

    expect(withWelcome).toEqual({
      encoding: "binary",
      opcode: 28,
      payload: Uint8Array.of(1, 2, 3, 4, 5),
    });
    expect(withoutWelcome).toEqual({
      encoding: "binary",
      opcode: 28,
      payload: Uint8Array.of(1, 2, 3),
    });

    commitMessage.fill(0);
    welcome.fill(0);
    expect(withWelcome).toEqual({
      encoding: "binary",
      opcode: 28,
      payload: Uint8Array.of(1, 2, 3, 4, 5),
    });
    expect(withoutWelcome).toEqual({
      encoding: "binary",
      opcode: 28,
      payload: Uint8Array.of(1, 2, 3),
    });
  });

  test("rejects invalid and oversized outbound MLS payloads", () => {
    expect(() =>
      encodeDaveGatewayWrite({
        keyPackageMessage: new Uint8Array(),
        kind: "key_package",
      }),
    ).toThrow("outside the supported range");
    expect(() =>
      encodeDaveGatewayWrite({
        keyPackageMessage: new Uint8Array(MAX_MLS_CONTROL_BYTES + 1),
        kind: "key_package",
      }),
    ).toThrow("outside the supported range");
    expect(() =>
      encodeDaveGatewayWrite({
        commitMessage: new Uint8Array(600_000),
        kind: "commit_welcome",
        welcome: new Uint8Array(600_000),
      }),
    ).toThrow("configured byte limit");
  });
});

function encodeProposalsPayload(
  operation: 0 | 1,
  vectorValue: Uint8Array,
): Uint8Array {
  const vector = encodeMlsVector(vectorValue);
  const payload = new Uint8Array(1 + vector.byteLength);
  payload[0] = operation;
  payload.set(vector, 1);
  return payload;
}

function encodeRevokePayload(references: readonly Uint8Array[]): Uint8Array {
  const encodedReferences = references.map((reference) =>
    encodeMlsVector(reference),
  );
  const byteLength = encodedReferences.reduce(
    (total, reference) => total + reference.byteLength,
    0,
  );
  const vectorValue = new Uint8Array(byteLength);
  let offset = 0;
  for (const reference of encodedReferences) {
    vectorValue.set(reference, offset);
    offset += reference.byteLength;
  }
  return encodeProposalsPayload(1, vectorValue);
}
