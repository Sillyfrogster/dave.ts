import { describe, expect, test } from "bun:test";

import {
  encodeVoiceGatewayClientMessage,
  type VoiceGatewayClientCommand,
} from "../../src/gateway/client-payloads.js";

const SERVER_ID = "41771983423143937";
const USER_ID = "104694319306248192";
const SESSION_ID = "my_session_id";
const TOKEN = "my_token";

function parseMessage(command: VoiceGatewayClientCommand): unknown {
  const encoded = encodeVoiceGatewayClientMessage(command);
  expect(typeof encoded).toBe("string");
  return JSON.parse(encoded);
}

describe("Voice Gateway client payload encoder", () => {
  test("encodes Identify with an explicit DAVE protocol version", () => {
    expect(
      parseMessage({
        kind: "identify",
        maxDaveProtocolVersion: 1,
        serverId: SERVER_ID,
        selfUserId: USER_ID,
        sessionId: SESSION_ID,
        token: TOKEN,
      }),
    ).toEqual({
      d: {
        max_dave_protocol_version: 1,
        server_id: SERVER_ID,
        session_id: SESSION_ID,
        token: TOKEN,
        user_id: USER_ID,
      },
      op: 0,
    });
  });

  test("encodes Identify that declines DAVE with version 0", () => {
    const message = parseMessage({
      kind: "identify",
      maxDaveProtocolVersion: 0,
      serverId: SERVER_ID,
      selfUserId: USER_ID,
      sessionId: SESSION_ID,
      token: TOKEN,
    }) as { d: { max_dave_protocol_version: number } };

    expect(message.d.max_dave_protocol_version).toBe(0);
  });

  test("encodes Select Protocol for UDP voice", () => {
    expect(
      parseMessage({
        address: "203.0.113.5",
        kind: "select_protocol",
        mode: "aead_aes256_gcm_rtpsize",
        port: 50_000,
      }),
    ).toEqual({
      d: {
        data: {
          address: "203.0.113.5",
          mode: "aead_aes256_gcm_rtpsize",
          port: 50_000,
        },
        protocol: "udp",
      },
      op: 1,
    });
  });

  test("encodes Resume with the last received server sequence", () => {
    expect(
      parseMessage({
        kind: "resume",
        sequenceAck: 10,
        serverId: SERVER_ID,
        sessionId: SESSION_ID,
        token: TOKEN,
      }),
    ).toEqual({
      d: {
        seq_ack: 10,
        server_id: SERVER_ID,
        session_id: SESSION_ID,
        token: TOKEN,
      },
      op: 7,
    });
  });

  test("encodes Resume without a received sequence as seq_ack -1", () => {
    const message = parseMessage({
      kind: "resume",
      serverId: SERVER_ID,
      sessionId: SESSION_ID,
      token: TOKEN,
    }) as { d: { seq_ack: number } };

    expect(message.d.seq_ack).toBe(-1);
  });

  test("encodes Heartbeat with nonce and acknowledged sequence", () => {
    expect(
      parseMessage({ kind: "heartbeat", nonce: 1501184119561, sequenceAck: 10 }),
    ).toEqual({
      d: { seq_ack: 10, t: 1501184119561 },
      op: 3,
    });
  });

  test("encodes Heartbeat without a received sequence as seq_ack -1", () => {
    const message = parseMessage({
      kind: "heartbeat",
      nonce: 1,
    }) as { d: { seq_ack: number } };

    expect(message.d.seq_ack).toBe(-1);
  });

  test("encodes Speaking flag combinations as the documented bitmask", () => {
    const cases: readonly [
      Omit<VoiceGatewayClientCommand & { kind: "speaking" }, "kind" | "ssrc">,
      number,
    ][] = [
      [{}, 0],
      [{ microphone: true }, 1],
      [{ soundshare: true }, 2],
      [{ microphone: true, priority: true }, 5],
      [{ microphone: true, priority: true, soundshare: true }, 7],
    ];

    for (const [flags, expected] of cases) {
      expect(parseMessage({ kind: "speaking", ssrc: 1, ...flags })).toEqual({
        d: { delay: 0, speaking: expected, ssrc: 1 },
        op: 5,
      });
    }
  });

  test("encodes Speaking with a caller-provided delay", () => {
    const message = parseMessage({
      kind: "speaking",
      delay: 20,
      microphone: true,
      ssrc: 0xffff_ffff,
    }) as { d: { delay: number; ssrc: number } };

    expect(message.d.delay).toBe(20);
    expect(message.d.ssrc).toBe(0xffff_ffff);
  });

  test("rejects malformed identifiers and credentials", () => {
    const identify = {
      kind: "identify",
      maxDaveProtocolVersion: 1,
      serverId: SERVER_ID,
      selfUserId: USER_ID,
      sessionId: SESSION_ID,
      token: TOKEN,
    } as const;

    const rejected: readonly VoiceGatewayClientCommand[] = [
      { ...identify, maxDaveProtocolVersion: 2 as 1 },
      { ...identify, serverId: "not-a-snowflake" },
      { ...identify, serverId: "18446744073709551616" },
      { ...identify, selfUserId: "01" },
      { ...identify, sessionId: "" },
      { ...identify, token: "" },
      { kind: "resume", serverId: "", sessionId: SESSION_ID, token: TOKEN },
    ];

    for (const command of rejected) {
      expect(() => encodeVoiceGatewayClientMessage(command)).toThrow(
        RangeError,
      );
    }
  });

  test("rejects out-of-range numeric fields", () => {
    const rejected: readonly VoiceGatewayClientCommand[] = [
      { kind: "heartbeat", nonce: -1 },
      { kind: "heartbeat", nonce: 1.5 },
      { kind: "heartbeat", nonce: Number.MAX_SAFE_INTEGER + 2 },
      { kind: "heartbeat", nonce: 1, sequenceAck: -2 },
      { kind: "heartbeat", nonce: 1, sequenceAck: 1.5 },
      { kind: "resume", sequenceAck: -2, serverId: SERVER_ID, sessionId: SESSION_ID, token: TOKEN },
      { kind: "speaking", ssrc: -1 },
      { kind: "speaking", ssrc: 0x1_0000_0000 },
      { kind: "speaking", ssrc: 1.5 },
      { kind: "speaking", delay: -1, ssrc: 1 },
      {
        address: "",
        kind: "select_protocol",
        mode: "aead_aes256_gcm_rtpsize",
        port: 50_000,
      },
      {
        address: "203.0.113.5",
        kind: "select_protocol",
        mode: "aead_aes256_gcm_rtpsize",
        port: 0,
      },
      {
        address: "203.0.113.5",
        kind: "select_protocol",
        mode: "xsalsa20_poly1305" as "aead_aes256_gcm_rtpsize",
        port: 50_000,
      },
    ];

    for (const command of rejected) {
      expect(() => encodeVoiceGatewayClientMessage(command)).toThrow(
        RangeError,
      );
    }
  });

  test("accepts an explicit seq_ack of -1", () => {
    const message = parseMessage({
      kind: "heartbeat",
      nonce: 1,
      sequenceAck: -1,
    }) as { d: { seq_ack: number } };

    expect(message.d.seq_ack).toBe(-1);
  });

  test("validation errors never echo the token", () => {
    try {
      encodeVoiceGatewayClientMessage({
        kind: "resume",
        serverId: "bad",
        sessionId: SESSION_ID,
        token: "secret-token-value",
      });
      throw new Error("expected encoding to reject the bad server ID");
    } catch (error: unknown) {
      expect(error).toBeInstanceOf(RangeError);
      expect((error as RangeError).message).not.toInclude("secret-token-value");
    }
  });
});
