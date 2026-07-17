import { expect, test } from "bun:test";

import { p256 } from "@noble/curves/nist.js";
import {
  defaultCredentialTypes,
  defaultExtensionTypes,
  defaultProposalTypes,
  encode,
  getCiphersuiteImpl,
  keyPackageDecoder,
  mlsMessageDecoder,
  mlsMessageEncoder,
  proposeExternal,
  protocolVersions,
  wireformats,
  type GroupInfo,
  type KeyPackage,
  type MlsMessage,
} from "ts-mls";

import { createDaveSession } from "../../src/index.js";
import type { DaveControlResult } from "../../src/session/types.js";
import { encodeMlsVector } from "../../src/internal/binary/mls-vector.js";
import { encodeSnowflakeBigEndian } from "../../src/internal/discord/snowflake.js";
import { EpochMediaCoordinator } from "../../src/internal/media/epoch-media-coordinator.js";
import type { MlsEngine, MlsOutput } from "../../src/internal/mls/engine.js";
import {
  encodeDaveExternalSender,
  type DaveExternalSender,
} from "../../src/internal/mls/external-sender.js";
import { createTsMlsEngine } from "../../src/internal/mls/ts-mls-engine.js";
import { ManualClock } from "../../src/internal/time/clock.js";

const GROUP_ID = "9001";
const OWNER_ID = "1001";
const PEER_ID = "1002";
const TRANSITION_ID = 7;
const EXTERNAL_PRIVATE_KEY = Uint8Array.from(
  { length: 32 },
  (_unused, index) => index + 1,
);
const EXTERNAL_SENDER: DaveExternalSender = {
  credentialIdentity: Uint8Array.of(1, 3, 3, 7),
  signaturePublicKey: p256.getPublicKey(EXTERNAL_PRIVATE_KEY, false),
};

test("public session completes a real MLS handshake and exchanges Opus", async () => {
  const owner = await createDaveSession({
    groupId: GROUP_ID,
    selfUserId: OWNER_ID,
  });
  const peer = await createTsMlsEngine({
    groupId: GROUP_ID,
    selfUserId: PEER_ID,
  });
  const peerMedia = new EpochMediaCoordinator(PEER_ID, new ManualClock());

  try {
    const ownerKeyPackageResult = await owner.handle({
      data: { dave_protocol_version: 1 },
      encoding: "json",
      opcode: 4,
    });
    await owner.handle({
      encoding: "binary",
      opcode: 25,
      payload: encodeDaveExternalSender(EXTERNAL_SENDER),
    });
    const ownerKeyPackage = decodeKeyPackage(
      requireBinaryWrite(ownerKeyPackageResult, 26),
    );
    const peerKeyPackage = decodeKeyPackage(
      requireOutput(
        await peer.advance({
          externalSender: EXTERNAL_SENDER,
          kind: "reinit",
        }),
        "key_package",
      ).message,
    );

    await owner.handle({
      data: { user_ids: [OWNER_ID, PEER_ID] },
      encoding: "json",
      opcode: 11,
    });
    const proposal = await createExternalAddProposal(
      peerKeyPackage,
      ownerKeyPackage.cipherSuite,
    );
    const proposalResult = await owner.handle({
      encoding: "binary",
      opcode: 27,
      payload: appendProposalPayload(proposal),
    });
    const commitAndWelcome = requireBinaryWrite(proposalResult, 28);
    const decodedCommit = mlsMessageDecoder(commitAndWelcome, 0);
    if (
      decodedCommit === undefined ||
      decodedCommit[0].wireformat !== wireformats.mls_public_message
    ) {
      throw new Error("session did not emit a public Commit");
    }
    const commit = commitAndWelcome.slice(0, decodedCommit[1]);
    const welcome = commitAndWelcome.slice(decodedCommit[1]);
    expect(welcome.byteLength).toBeGreaterThan(0);

    const ready = await owner.handle({
      encoding: "binary",
      opcode: 29,
      payload: transitionPayload(TRANSITION_ID, commit),
    });
    expect(ready).toEqual({
      effects: [
        {
          kind: "send",
          message: {
            data: { transition_id: TRANSITION_ID },
            encoding: "json",
            opcode: 23,
          },
        },
      ],
    });

    const peerEpoch = requireOutput(
      await peer.advance({
        expectedMemberIds: [OWNER_ID, PEER_ID],
        kind: "join_welcome",
        welcome,
      }),
      "epoch",
    ).snapshot;
    peerMedia.installEpoch(peerEpoch, TRANSITION_ID, 1);
    expect(peerMedia.executeTransition(TRANSITION_ID)).toBeTrue();
    await owner.handle({
      data: { transition_id: TRANSITION_ID },
      encoding: "json",
      opcode: 22,
    });

    const plaintext = Uint8Array.of(1, 2, 3, 4, 5);
    const protectedByOwner = owner.transformOpus({
      direction: "send",
      frame: plaintext,
    });
    expect(protectedByOwner.ok).toBeTrue();
    if (!protectedByOwner.ok) {
      throw new Error("owner media was not ready");
    }
    expect(
      peerMedia.transform({
        direction: "receive",
        frame: protectedByOwner.frame,
        senderId: OWNER_ID,
      }),
    ).toEqual({ frame: plaintext, ok: true, protection: "encrypted" });

    const protectedByPeer = peerMedia.transform({
      direction: "send",
      frame: plaintext,
    });
    expect(protectedByPeer.ok).toBeTrue();
    if (!protectedByPeer.ok) {
      throw new Error("peer media was not ready");
    }
    expect(
      owner.transformOpus({
        direction: "receive",
        frame: protectedByPeer.frame,
        senderId: PEER_ID,
      }),
    ).toEqual({ frame: plaintext, ok: true, protection: "encrypted" });
  } finally {
    peerMedia.close();
    peer.close();
    await owner.close();
  }
});

async function createExternalAddProposal(
  joiner: KeyPackage,
  cipherSuiteId: number,
): Promise<Uint8Array> {
  const cipherSuite = await getCiphersuiteImpl(
    "MLS_128_DHKEMP256_AES128GCM_SHA256_P256",
  );
  const groupInfo = {
    confirmationTag: new Uint8Array(),
    extensions: [],
    groupContext: {
      cipherSuite: cipherSuiteId,
      confirmedTranscriptHash: new Uint8Array(),
      epoch: 0n,
      extensions: [
        {
          extensionData: [
            {
              credential: {
                credentialType: defaultCredentialTypes.basic,
                identity: EXTERNAL_SENDER.credentialIdentity,
              },
              signaturePublicKey: EXTERNAL_SENDER.signaturePublicKey,
            },
          ],
          extensionType: defaultExtensionTypes.external_senders,
        },
      ],
      groupId: encodeSnowflakeBigEndian(GROUP_ID),
      treeHash: new Uint8Array(),
      version: protocolVersions.mls10,
    },
    signature: new Uint8Array(),
    signer: 0,
  } satisfies GroupInfo;
  const message = await proposeExternal(
    groupInfo,
    {
      add: { keyPackage: joiner },
      proposalType: defaultProposalTypes.add,
    },
    EXTERNAL_SENDER.signaturePublicKey,
    EXTERNAL_PRIVATE_KEY,
    cipherSuite,
  );
  return encode(mlsMessageEncoder, message);
}

function decodeKeyPackage(bytes: Uint8Array): KeyPackage {
  const decoded = keyPackageDecoder(bytes, 0);
  if (decoded === undefined || decoded[1] !== bytes.byteLength) {
    throw new Error("expected a bare KeyPackage");
  }
  return decoded[0];
}

function decodeCompleteMessage(bytes: Uint8Array): MlsMessage {
  const decoded = mlsMessageDecoder(bytes, 0);
  if (decoded === undefined || decoded[1] !== bytes.byteLength) {
    throw new Error("invalid test MLSMessage");
  }
  return decoded[0];
}

function requireBinaryWrite(
  control: DaveControlResult,
  opcode: 26 | 28,
): Uint8Array {
  const effect = control.effects[0];
  if (
    typeof effect !== "object" ||
    effect === null ||
    !("kind" in effect) ||
    effect.kind !== "send" ||
    !("message" in effect) ||
    typeof effect.message !== "object" ||
    effect.message === null ||
    !("encoding" in effect.message) ||
    effect.message.encoding !== "binary" ||
    !("opcode" in effect.message) ||
    effect.message.opcode !== opcode ||
    !("payload" in effect.message) ||
    !(effect.message.payload instanceof Uint8Array)
  ) {
    throw new Error(`expected binary opcode ${opcode}`);
  }
  return effect.message.payload;
}

function requireOutput<K extends MlsOutput["kind"]>(
  result: Awaited<ReturnType<MlsEngine["advance"]>>,
  kind: K,
): Extract<MlsOutput, { kind: K }> {
  if (!result.ok || result.output.kind !== kind) {
    throw new Error(`expected MLS output ${kind}`);
  }
  return result.output as Extract<MlsOutput, { kind: K }>;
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
