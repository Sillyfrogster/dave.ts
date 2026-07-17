import { describe, expect, test } from "bun:test";

import { p256 } from "@noble/curves/nist.js";
import {
  defaultCredentialTypes,
  defaultExtensionTypes,
  defaultProposalTypes,
  encode,
  getCiphersuiteImpl,
  keyPackageDecoder,
  mlsMessageEncoder,
  proposeExternal,
  protocolVersions,
  type GroupInfo,
  type KeyPackage,
  type Proposal,
} from "ts-mls";

import { encodeSnowflakeBigEndian } from "../../src/internal/discord/snowflake.js";
import type { MlsEngine, MlsOutput } from "../../src/internal/mls/engine.js";
import type { DaveExternalSender } from "../../src/internal/mls/external-sender.js";
import { createTsMlsEngine } from "../../src/internal/mls/ts-mls-engine.js";

const GROUP_ID = "9001";
const OWNER_ID = "1001";
const JOINER_ID = "1002";
const EXTERNAL_PRIVATE_KEY = Uint8Array.from(
  { length: 32 },
  (_unused, index) => index + 1,
);
const EXTERNAL_SENDER: DaveExternalSender = {
  credentialIdentity: Uint8Array.of(7, 6, 5, 4),
  signaturePublicKey: p256.getPublicKey(EXTERNAL_PRIVATE_KEY, false),
};

describe("ts-mls DAVE engine", () => {
  test("promotes its echoed Commit and joins the same epoch from Welcome", async () => {
    const owner = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: OWNER_ID,
    });
    const joiner = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: JOINER_ID,
    });

    try {
      const ownerKeyPackage = await resetAndDecodeKeyPackage(owner);
      const joinerKeyPackage = await resetAndDecodeKeyPackage(joiner);
      const proposal = await createExternalAddProposal(
        joinerKeyPackage,
        ownerKeyPackage.cipherSuite,
      );

      const staged = await owner.advance({
        expectedMemberIds: [OWNER_ID, JOINER_ID],
        kind: "append_proposals",
        messageVector: proposal,
      });
      expect(staged.ok).toBeTrue();
      const commit = requireOutput(staged, "commit");
      expect(commit.welcome).toBeDefined();

      const promoted = await owner.advance({
        expectedMemberIds: [OWNER_ID, JOINER_ID],
        kind: "apply_commit",
        message: commit.message,
      });
      const ownerEpoch = requireOutput(promoted, "epoch").snapshot;

      const joined = await joiner.advance({
        expectedMemberIds: [OWNER_ID, JOINER_ID],
        kind: "join_welcome",
        welcome: commit.welcome!,
      });
      const joinerEpoch = requireOutput(joined, "epoch").snapshot;

      expect(ownerEpoch.epoch).toBe(1n);
      expect(joinerEpoch.epoch).toBe(1n);
      expect(secretMap(ownerEpoch)).toEqual(secretMap(joinerEpoch));
      expect([...secretMap(ownerEpoch).keys()].sort()).toEqual([
        OWNER_ID,
        JOINER_ID,
      ].sort());
    } finally {
      owner.close();
      joiner.close();
    }
  });

  test("applies a competing established-group Commit to proposal state", async () => {
    const owner = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: OWNER_ID,
    });
    const peer = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: JOINER_ID,
    });
    const third = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: "1003",
    });

    try {
      const ownerKeyPackage = await resetAndDecodeKeyPackage(owner);
      const peerKeyPackage = await resetAndDecodeKeyPackage(peer);
      const initialProposal = await createExternalAddProposal(
        peerKeyPackage,
        ownerKeyPackage.cipherSuite,
      );
      const initialCommit = requireOutput(
        await owner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "append_proposals",
          messageVector: initialProposal,
        }),
        "commit",
      );
      requireOutput(
        await owner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "apply_commit",
          message: initialCommit.message,
        }),
        "epoch",
      );
      requireOutput(
        await peer.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "join_welcome",
          welcome: initialCommit.welcome!,
        }),
        "epoch",
      );

      const thirdKeyPackage = await resetAndDecodeKeyPackage(third);
      const nextProposal = await createExternalAddProposal(
        thirdKeyPackage,
        ownerKeyPackage.cipherSuite,
        1n,
      );
      const expected = [OWNER_ID, JOINER_ID, "1003"];
      const ownerCandidate = requireOutput(
        await owner.advance({
          expectedMemberIds: expected,
          kind: "append_proposals",
          messageVector: nextProposal,
        }),
        "commit",
      );
      requireOutput(
        await peer.advance({
          expectedMemberIds: expected,
          kind: "append_proposals",
          messageVector: nextProposal,
        }),
        "commit",
      );

      const ownerEpoch = requireOutput(
        await owner.advance({
          expectedMemberIds: expected,
          kind: "apply_commit",
          message: ownerCandidate.message,
        }),
        "epoch",
      ).snapshot;
      const peerEpoch = requireOutput(
        await peer.advance({
          expectedMemberIds: expected,
          kind: "apply_commit",
          message: ownerCandidate.message,
        }),
        "epoch",
      ).snapshot;
      const thirdEpoch = requireOutput(
        await third.advance({
          expectedMemberIds: expected,
          kind: "join_welcome",
          welcome: ownerCandidate.welcome!,
        }),
        "epoch",
      ).snapshot;

      expect(ownerEpoch.epoch).toBe(2n);
      expect(secretMap(peerEpoch)).toEqual(secretMap(ownerEpoch));
      expect(secretMap(thirdEpoch)).toEqual(secretMap(ownerEpoch));
    } finally {
      owner.close();
      peer.close();
      third.close();
    }
  });

  test("accepts a same-user Remove and Add replacement batch", async () => {
    const owner = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: OWNER_ID,
    });
    const peer = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: JOINER_ID,
    });
    const replacement = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: JOINER_ID,
    });

    try {
      const ownerKeyPackage = await resetAndDecodeKeyPackage(owner);
      const peerKeyPackage = await resetAndDecodeKeyPackage(peer);
      const initialProposal = await createExternalAddProposal(
        peerKeyPackage,
        ownerKeyPackage.cipherSuite,
      );
      const initialCommit = requireOutput(
        await owner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "append_proposals",
          messageVector: initialProposal,
        }),
        "commit",
      );
      requireOutput(
        await owner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "apply_commit",
          message: initialCommit.message,
        }),
        "epoch",
      );
      requireOutput(
        await peer.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "join_welcome",
          welcome: initialCommit.welcome!,
        }),
        "epoch",
      );

      const replacementKeyPackage = await resetAndDecodeKeyPackage(replacement);
      const remove = await createExternalProposal(
        {
          proposalType: defaultProposalTypes.remove,
          remove: { removed: 1 },
        },
        ownerKeyPackage.cipherSuite,
        1n,
      );
      const add = await createExternalAddProposal(
        replacementKeyPackage,
        ownerKeyPackage.cipherSuite,
        1n,
      );
      const replacementBatch = new Uint8Array(remove.byteLength + add.byteLength);
      replacementBatch.set(remove);
      replacementBatch.set(add, remove.byteLength);

      const candidate = requireOutput(
        await owner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "append_proposals",
          messageVector: replacementBatch,
        }),
        "commit",
      );
      const ownerEpoch = requireOutput(
        await owner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "apply_commit",
          message: candidate.message,
        }),
        "epoch",
      ).snapshot;
      const replacementEpoch = requireOutput(
        await replacement.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "join_welcome",
          welcome: candidate.welcome!,
        }),
        "epoch",
      ).snapshot;

      expect(ownerEpoch.epoch).toBe(2n);
      expect(secretMap(replacementEpoch)).toEqual(secretMap(ownerEpoch));
      expect([...secretMap(ownerEpoch).keys()].sort()).toEqual(
        [OWNER_ID, JOINER_ID].sort(),
      );
    } finally {
      owner.close();
      peer.close();
      replacement.close();
    }
  });

  test("classifies a tampered Welcome ciphertext as remote invalid input", async () => {
    const owner = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: OWNER_ID,
    });
    const joiner = await createTsMlsEngine({
      groupId: GROUP_ID,
      selfUserId: JOINER_ID,
    });

    try {
      const ownerKeyPackage = await resetAndDecodeKeyPackage(owner);
      const joinerKeyPackage = await resetAndDecodeKeyPackage(joiner);
      const proposal = await createExternalAddProposal(
        joinerKeyPackage,
        ownerKeyPackage.cipherSuite,
      );
      const candidate = requireOutput(
        await owner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "append_proposals",
          messageVector: proposal,
        }),
        "commit",
      );
      const validWelcome = candidate.welcome!;
      const tamperedWelcome = Uint8Array.from(validWelcome);
      tamperedWelcome[tamperedWelcome.byteLength - 1]! ^= 1;

      expect(
        await joiner.advance({
          expectedMemberIds: [OWNER_ID, JOINER_ID],
          kind: "join_welcome",
          welcome: tamperedWelcome,
        }),
      ).toEqual({ ok: false, reason: "invalid" });

      expect(
        requireOutput(
          await joiner.advance({
            expectedMemberIds: [OWNER_ID, JOINER_ID],
            kind: "join_welcome",
            welcome: validWelcome,
          }),
          "epoch",
        ).snapshot.epoch,
      ).toBe(1n);
    } finally {
      owner.close();
      joiner.close();
    }
  });

});

async function resetAndDecodeKeyPackage(engine: MlsEngine): Promise<KeyPackage> {
  const reset = await engine.advance({
    externalSender: EXTERNAL_SENDER,
    kind: "reinit",
  });
  const bytes = requireOutput(reset, "key_package").message;
  const decoded = keyPackageDecoder(bytes, 0);
  if (decoded === undefined || decoded[1] !== bytes.byteLength) {
    throw new Error("engine did not emit a bare KeyPackage");
  }
  return decoded[0];
}

async function createExternalAddProposal(
  joiner: KeyPackage,
  cipherSuiteId: number,
  epoch = 0n,
): Promise<Uint8Array> {
  return createExternalProposal(
    {
      add: { keyPackage: joiner },
      proposalType: defaultProposalTypes.add,
    },
    cipherSuiteId,
    epoch,
  );
}

async function createExternalProposal(
  proposal: Proposal,
  cipherSuiteId: number,
  epoch = 0n,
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
      epoch,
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
    proposal,
    EXTERNAL_SENDER.signaturePublicKey,
    EXTERNAL_PRIVATE_KEY,
    cipherSuite,
  );
  return encode(mlsMessageEncoder, message);
}

function requireOutput<K extends MlsOutput["kind"]>(
  result: Awaited<ReturnType<MlsEngine["advance"]>>,
  kind: K,
): Extract<MlsOutput, { kind: K }> {
  if (!result.ok || result.output.kind !== kind) {
    throw new Error(
      `expected MLS output ${kind}, received ${
        result.ok ? result.output.kind : result.reason
      }`,
    );
  }
  return result.output as Extract<MlsOutput, { kind: K }>;
}

function secretMap(snapshot: {
  readonly members: readonly { baseSecret: Uint8Array; userId: string }[];
}): Map<string, string> {
  return new Map(
    snapshot.members.map((member) => [
      member.userId,
      Buffer.from(member.baseSecret).toString("hex"),
    ]),
  );
}
