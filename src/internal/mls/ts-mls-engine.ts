import { timingSafeEqual } from "node:crypto";

import {
  CodecError,
  CryptoError,
  CryptoVerificationError,
  UsageError,
  ValidationError,
  bytesToBase64,
  clientStateDecoder,
  clientStateEncoder,
  contentTypes,
  createCommit,
  createGroup,
  defaultCredentialTypes,
  defaultExtensionTypes,
  defaultProposalTypes,
  encode,
  getCiphersuiteImpl,
  getGroupMembers,
  getLeafNodeAt,
  isDefaultCredential,
  isDefaultExtension,
  isDefaultProposal,
  joinGroupWithExtensions,
  keyPackageEncoder,
  mlsExporter,
  mlsMessageDecoder,
  mlsMessageEncoder,
  processMessage,
  proposalOrRefTypes,
  protocolVersions,
  senderTypes,
  wireformats,
  type CiphersuiteImpl,
  type ClientState,
  type ExternalSender,
  type LeafNode,
  type MlsContext,
  type MlsFramedMessage,
  type MlsMessage,
  type MlsWelcomeMessage,
} from "ts-mls";

import {
  encodeSnowflakeBigEndian,
  encodeSnowflakeLittleEndian,
  parseSnowflake,
} from "../discord/snowflake.js";
import type {
  MlsCommand,
  MlsEngine,
  MlsEngineFactory,
  MlsEpochSnapshot,
  MlsResult,
} from "./engine.js";
import {
  daveExternalSendersEqual,
  decodeDaveExternalSender,
  encodeDaveExternalSender,
  type DaveExternalSender,
} from "./external-sender.js";
import {
  DAVE_MLS_CIPHERSUITE,
  DAVE_MLS_CIPHERSUITE_NAME,
  clearDavePrivateKeyPackage,
  createDaveAuthenticationService,
  createDaveMlsClientConfig,
  generateDaveKeyPackage,
  hasDaveMemberKeyPackageProfile,
  hasDaveMemberLeafProfile,
  type DaveKeyPackage,
} from "./ts-mls-profile.js";

const MAX_MLS_MESSAGE_BYTES = 1024 * 1024;
const MAX_WELCOME_BYTES = 4 * 1024 * 1024;
const MAX_PROPOSALS = 4096;
const HASH_REFERENCE_BYTES = 32;
const MEDIA_BASE_SECRET_BYTES = 16;
const MEDIA_EXPORTER_LABEL = "Discord Secure Frames v0";
const WELCOME_HEADER = Uint8Array.of(0, 1, 0, 3);
interface OwnedState {
  readonly backing: Uint8Array;
  readonly value: ClientState;
}

interface StagedCandidate {
  readonly commit: Uint8Array;
  readonly state: OwnedState;
}

class RemoteMalformedError extends Error {}
class RemoteInvalidError extends Error {}
class EngineStateError extends Error {}

export const createTsMlsEngine: MlsEngineFactory = async (options) => {
  parseSnowflake(options.groupId);
  parseSnowflake(options.selfUserId);
  return new TsMlsEngine(options.groupId, options.selfUserId);
};

class TsMlsEngine implements MlsEngine {
  readonly #encodedGroupId: Uint8Array;
  readonly #selfUserId: string;

  #advancing = false;
  #candidate: StagedCandidate | undefined;
  #cipherSuite: CiphersuiteImpl | undefined;
  #closed = false;
  #context: MlsContext | undefined;
  #currentState: OwnedState | undefined;
  #externalSender: DaveExternalSender | undefined;
  #keyPackage: DaveKeyPackage | undefined;
  #pendingGroup: OwnedState | undefined;
  #proposalState: OwnedState | undefined;

  constructor(groupId: string, selfUserId: string) {
    this.#selfUserId = selfUserId;
    this.#encodedGroupId = encodeSnowflakeBigEndian(groupId);
  }

  async advance(command: MlsCommand): Promise<MlsResult> {
    if (this.#closed) {
      return rejected("unexpected");
    }
    if (this.#advancing) {
      this.close();
      return rejected("unexpected");
    }

    this.#advancing = true;
    try {
      switch (command.kind) {
        case "reinit":
          return accepted(await this.#reinit(command.externalSender));
        case "set_external_sender":
          return accepted(await this.#setExternalSender(command.externalSender));
        case "append_proposals":
          return accepted(
            await this.#appendProposals(
              command.messageVector,
              command.expectedMemberIds,
            ),
          );
        case "revoke_proposals":
          return accepted(
            await this.#revokeProposals(
              command.references,
              command.expectedMemberIds,
            ),
          );
        case "apply_commit":
          return accepted(
            await this.#applyCommit(
              command.message,
              command.expectedMemberIds,
            ),
          );
        case "join_welcome":
          return accepted(
            await this.#joinWelcome(
              command.welcome,
              command.expectedMemberIds,
            ),
          );
      }
    } catch (error) {
      if (error instanceof RemoteMalformedError || error instanceof CodecError) {
        return rejected("malformed");
      }
      if (
        error instanceof RemoteInvalidError ||
        error instanceof ValidationError ||
        error instanceof CryptoVerificationError ||
        error instanceof UsageError
      ) {
        return rejected("invalid");
      }

      this.close();
      return rejected("unexpected");
    } finally {
      this.#advancing = false;
    }
  }

  close(): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;

    clearOwnedState(this.#pendingGroup);
    clearOwnedState(this.#currentState);
    clearOwnedState(this.#proposalState);
    clearOwnedState(this.#candidate?.state);
    this.#candidate?.commit.fill(0);
    if (this.#keyPackage !== undefined) {
      clearDavePrivateKeyPackage(this.#keyPackage.privatePackage);
    }
    clearDaveExternalSender(this.#externalSender);

    this.#pendingGroup = undefined;
    this.#currentState = undefined;
    this.#proposalState = undefined;
    this.#candidate = undefined;
    this.#keyPackage = undefined;
    this.#externalSender = undefined;
    this.#context = undefined;
    this.#cipherSuite = undefined;
    this.#encodedGroupId.fill(0);
  }

  async #reinit(externalSender?: DaveExternalSender) {
    const cipherSuite = await getCiphersuiteImpl(DAVE_MLS_CIPHERSUITE_NAME);
    const keyPackage = await generateDaveKeyPackage(this.#selfUserId);

    try {
      const encoded = encode(keyPackageEncoder, keyPackage.publicPackage);

      this.#assertStillOpen();
      this.#clearGroupState();
      if (this.#keyPackage !== undefined) {
        clearDavePrivateKeyPackage(this.#keyPackage.privatePackage);
      }
      this.#keyPackage = keyPackage;
      this.#cipherSuite = cipherSuite;
      if (externalSender !== undefined) {
        await this.#installExternalSender(externalSender);
      }
      return { kind: "key_package" as const, message: encoded };
    } catch (error) {
      if (this.#keyPackage !== keyPackage) {
        clearDavePrivateKeyPackage(keyPackage.privatePackage);
      }
      throw error;
    }
  }

  async #setExternalSender(externalSender: DaveExternalSender) {
    await this.#installExternalSender(externalSender);
    return { kind: "none" as const };
  }

  async #installExternalSender(externalSender: DaveExternalSender) {
    const keyPackage = this.#keyPackage;
    const cipherSuite = this.#cipherSuite;
    if (keyPackage === undefined || cipherSuite === undefined) {
      throw new EngineStateError("Cannot install an external sender before reinit");
    }

    const sender = ownExternalSender(externalSender);
    const context: MlsContext = {
      authService: createDaveAuthenticationService(sender),
      cipherSuite,
      clientConfig: createDaveMlsClientConfig(),
    };
    let rawState: ClientState | undefined;
    let pending: OwnedState | undefined;
    try {
      const external: ExternalSender = {
        credential: {
          credentialType: defaultCredentialTypes.basic,
          identity: Uint8Array.from(sender.credentialIdentity),
        },
        signaturePublicKey: Uint8Array.from(sender.signaturePublicKey),
      };
      rawState = await createGroup({
        context,
        extensions: [
          {
            extensionType: defaultExtensionTypes.external_senders,
            extensionData: [external],
          },
        ],
        groupId: Uint8Array.from(this.#encodedGroupId),
        keyPackage: keyPackage.publicPackage,
        privateKeyPackage: keyPackage.privatePackage,
      });
      pending = cloneOwnedState(rawState);
      this.#assertStateAnchor(pending.value, sender, 0n);

      this.#assertStillOpen();
      this.#clearGroupState();
      this.#context = context;
      this.#externalSender = sender;
      this.#pendingGroup = pending;
      pending = undefined;
    } catch (error) {
      clearOwnedState(pending);
      clearDaveExternalSender(sender);
      throw error;
    } finally {
      if (rawState !== undefined) {
        const protectedBytes = collectByteArrays(keyPackage, sender);
        clearByteArraysExcept(rawState, protectedBytes);
      }
    }
  }

  async #appendProposals(
    input: Uint8Array,
    expectedMemberIds: readonly string[],
  ) {
    const context = this.#requireContext();
    const expected = expectedRoster(expectedMemberIds, this.#selfUserId);
    const source = this.#proposalState ?? this.#currentState ?? this.#pendingGroup;
    if (source === undefined) {
      throw new EngineStateError("No MLS group is available for proposals");
    }

    const bytes = snapshotRemote(input, MAX_MLS_MESSAGE_BYTES);
    if (bytes.byteLength === 0) {
      throw new RemoteMalformedError("Proposal vector is empty");
    }

    const messages: MlsFramedMessage[] = [];
    let cursor = 0;
    while (cursor < bytes.byteLength) {
      if (messages.length >= MAX_PROPOSALS) {
        throw new RemoteMalformedError("Too many MLS proposals");
      }
      const decoded = decodeCanonicalMessageAt(bytes, cursor);
      if (!isFramedMessage(decoded.message)) {
        throw new RemoteInvalidError("Proposal entry is not framed");
      }
      messages.push(decoded.message);
      cursor += decoded.bytesRead;
    }

    let working = cloneOwnedState(source.value);
    try {
      for (const message of messages) {
        this.#assertExternalProposal(message, working.value, expected);
        const before = Object.keys(working.value.unappliedProposals);
        const protectedBytes = collectByteArrays(working.value);
        const result = await runRemoteCryptoOperation(() =>
          processMessage({
            callback: (incoming) =>
              incoming.kind === "proposal" ? "accept" : "reject",
            context,
            message,
            state: working.value,
          }),
        );
        if (
          result.kind !== "newState" ||
          result.actionTaken !== "accept" ||
          result.senderLeafIndex !== undefined
        ) {
          throw new RemoteInvalidError("External proposal was not accepted");
        }

        const after = Object.keys(result.newState.unappliedProposals);
        if (
          after.length !== before.length + 1 ||
          after.filter((reference) => !before.includes(reference)).length !== 1
        ) {
          throw new RemoteInvalidError("Duplicate MLS proposal reference");
        }

        const next = cloneOwnedState(result.newState);
        clearByteArraysExcept(result.newState, protectedBytes);
        clearOwnedState(working);
        working = next;
      }

      this.#assertStateAnchor(working.value, this.#requireExternalSender());
      const built = await this.#buildCandidate(working, expected);
      try {
        this.#assertStillOpen();
        this.#replaceProposalState(working, built.candidate);
        working = undefined as never;
        return built.output;
      } catch (error) {
        clearStagedCandidate(built.candidate);
        throw error;
      }
    } finally {
      clearOwnedState(working);
      bytes.fill(0);
    }
  }

  async #revokeProposals(
    references: readonly Uint8Array[],
    expectedMemberIds: readonly string[],
  ) {
    const expected = expectedRoster(expectedMemberIds, this.#selfUserId);
    const source = this.#proposalState;
    if (source === undefined || references.length === 0) {
      throw new RemoteInvalidError("There are no proposals to revoke");
    }
    if (references.length > MAX_PROPOSALS) {
      throw new RemoteMalformedError("Too many proposal references");
    }

    let working = cloneOwnedState(source.value);
    try {
      const nextProposals = { ...working.value.unappliedProposals };
      const seen = new Set<string>();
      for (const reference of references) {
        const owned = snapshotRemote(reference, HASH_REFERENCE_BYTES);
        if (owned.byteLength !== HASH_REFERENCE_BYTES) {
          throw new RemoteMalformedError("Invalid proposal reference length");
        }
        const key = bytesToBase64(owned);
        owned.fill(0);
        if (seen.has(key) || nextProposals[key] === undefined) {
          throw new RemoteInvalidError("Unknown proposal reference");
        }
        seen.add(key);
        delete nextProposals[key];
      }

      const changed = cloneOwnedState({
        ...working.value,
        unappliedProposals: nextProposals,
      });
      clearOwnedState(working);
      working = changed;

      if (Object.keys(nextProposals).length === 0) {
        this.#assertStillOpen();
        clearOwnedState(this.#proposalState);
        clearOwnedState(this.#candidate?.state);
        this.#candidate?.commit.fill(0);
        this.#proposalState = undefined;
        this.#candidate = undefined;
        clearOwnedState(working);
        working = undefined as never;
        return { kind: "none" as const };
      }

      const built = await this.#buildCandidate(working, expected);
      try {
        this.#assertStillOpen();
        this.#replaceProposalState(working, built.candidate);
        working = undefined as never;
        return built.output;
      } catch (error) {
        clearStagedCandidate(built.candidate);
        throw error;
      }
    } finally {
      clearOwnedState(working);
    }
  }

  async #buildCandidate(
    proposalState: OwnedState,
    expected: ReadonlySet<string>,
  ) {
    const protectedBytes = collectByteArrays(proposalState.value);
    const result = await createCommit({
      context: this.#requireContext(),
      ratchetTreeExtension: true,
      state: proposalState.value,
      wireAsPublicMessage: true,
    });

    let candidateState: OwnedState | undefined;
    try {
      candidateState = cloneOwnedState(result.newState);
      this.#assertStateProfile(candidateState.value, expected);

      const commit = encode(mlsMessageEncoder, result.commit);
      const welcome =
        result.welcome === undefined
          ? undefined
          : encodeBareWelcome(result.welcome);
      const hasAdd = Object.values(proposalState.value.unappliedProposals).some(
        ({ proposal }) =>
          isDefaultProposal(proposal) &&
          proposal.proposalType === defaultProposalTypes.add,
      );
      if (hasAdd !== (welcome !== undefined)) {
        throw new EngineStateError("ts-mls emitted an inconsistent Welcome");
      }

      if (result.commit.wireformat !== wireformats.mls_public_message) {
        throw new EngineStateError("ts-mls emitted a non-public Commit");
      }

      const candidate: StagedCandidate = {
        commit: Uint8Array.from(commit),
        state: candidateState,
      };
      candidateState = undefined;
      return {
        candidate,
        output: {
          kind: "commit" as const,
          message: commit,
          ...(welcome === undefined ? {} : { welcome }),
        },
      };
    } finally {
      clearOwnedState(candidateState);
      clearByteArraysExcept(result.newState, protectedBytes);
    }
  }

  async #applyCommit(
    input: Uint8Array,
    expectedMemberIds: readonly string[],
  ) {
    const expected = expectedRoster(expectedMemberIds, this.#selfUserId);
    const proposalState = this.#proposalState;
    const candidate = this.#candidate;
    if (proposalState === undefined || candidate === undefined) {
      throw new RemoteInvalidError("No matching proposal state exists");
    }

    const bytes = snapshotRemote(input, MAX_MLS_MESSAGE_BYTES);
    try {
      const decoded = decodeCanonicalMessage(bytes);
      if (!isFramedMessage(decoded)) {
        throw new RemoteInvalidError("Commit is not a framed message");
      }
      this.#assertMemberCommit(decoded, proposalState.value);
      this.#assertCommitReferences(decoded, proposalState.value);

      if (equalBytes(bytes, candidate.commit)) {
        const snapshot = await this.#deriveEpochSnapshot(
          candidate.state.value,
          expected,
        );
        try {
          this.#assertStillOpen();
          const promoted = candidate.state;
          this.#publishCurrent(promoted);
          return { kind: "epoch" as const, snapshot };
        } catch (error) {
          clearEpochSnapshot(snapshot);
          throw error;
        }
      }

      if (proposalState.value.groupContext.epoch === 0n) {
        throw new RemoteInvalidError("Competing initial Commit requires Welcome");
      }

      const protectedBytes = collectByteArrays(proposalState.value);
      const result = await runRemoteCryptoOperation(() =>
        processMessage({
          callback: (incoming) =>
            incoming.kind === "commit" ? "accept" : "reject",
          context: this.#requireContext(),
          message: decoded,
          state: proposalState.value,
        }),
      );
      if (
        result.kind !== "newState" ||
        result.actionTaken !== "accept" ||
        result.senderLeafIndex === undefined
      ) {
        throw new RemoteInvalidError("Competing Commit was not accepted");
      }

      let next: OwnedState | undefined = cloneOwnedState(result.newState);
      try {
        const snapshot = await this.#deriveEpochSnapshot(next.value, expected);
        try {
          this.#assertStillOpen();
          this.#publishCurrent(next);
          next = undefined;
          return { kind: "epoch" as const, snapshot };
        } catch (error) {
          clearEpochSnapshot(snapshot);
          throw error;
        }
      } finally {
        clearOwnedState(next);
        clearByteArraysExcept(result.newState, protectedBytes);
      }
    } finally {
      bytes.fill(0);
    }
  }

  async #joinWelcome(
    input: Uint8Array,
    expectedMemberIds: readonly string[],
  ) {
    const pending = this.#pendingGroup;
    const keyPackage = this.#keyPackage;
    if (pending === undefined || keyPackage === undefined) {
      throw new RemoteInvalidError("No one-time KeyPackage is available");
    }
    const expected = expectedRoster(expectedMemberIds, this.#selfUserId);
    const bytes = snapshotRemote(input, MAX_WELCOME_BYTES);
    const wrapped = new Uint8Array(WELCOME_HEADER.byteLength + bytes.byteLength);
    wrapped.set(WELCOME_HEADER);
    wrapped.set(bytes, WELCOME_HEADER.byteLength);

    try {
      const decoded = decodeCanonicalMessage(wrapped);
      if (decoded.wireformat !== wireformats.mls_welcome) {
        throw new RemoteInvalidError("Input is not a Welcome");
      }
      if (
        decoded.version !== protocolVersions.mls10 ||
        decoded.welcome.cipherSuite !== DAVE_MLS_CIPHERSUITE
      ) {
        throw new RemoteInvalidError("Welcome uses the wrong MLS profile");
      }

      const protectedBytes = collectByteArrays(keyPackage);
      const joined = await runRemoteCryptoOperation(() =>
        joinGroupWithExtensions({
          context: this.#requireContext(),
          keyPackage: keyPackage.publicPackage,
          privateKeys: keyPackage.privatePackage,
          welcome: decoded.welcome,
        }),
      );
      if (
        joined.groupInfoExtensions.length !== 1 ||
        joined.groupInfoExtensions[0]?.extensionType !==
          defaultExtensionTypes.ratchet_tree
      ) {
        clearByteArraysExcept(joined.state, protectedBytes);
        throw new RemoteInvalidError("Welcome lacks one inline RatchetTree");
      }

      let next: OwnedState | undefined = cloneOwnedState(joined.state);
      try {
        const snapshot = await this.#deriveEpochSnapshot(next.value, expected);
        try {
          this.#assertStillOpen();
          this.#publishCurrent(next);
          next = undefined;
          return { kind: "epoch" as const, snapshot };
        } catch (error) {
          clearEpochSnapshot(snapshot);
          throw error;
        }
      } finally {
        clearOwnedState(next);
        clearByteArraysExcept(joined.state, protectedBytes);
      }
    } finally {
      wrapped.fill(0);
      bytes.fill(0);
    }
  }

  #assertExternalProposal(
    message: MlsFramedMessage,
    state: ClientState,
    expected: ReadonlySet<string>,
  ): void {
    if (
      message.version !== protocolVersions.mls10 ||
      message.wireformat !== wireformats.mls_public_message
    ) {
      throw new RemoteInvalidError("External proposal must be public MLS 1.0");
    }
    const content = message.publicMessage.content;
    if (
      content.contentType !== contentTypes.proposal ||
      content.sender.senderType !== senderTypes.external ||
      content.sender.senderIndex !== 0 ||
      content.epoch !== state.groupContext.epoch ||
      !equalBytes(content.groupId, this.#encodedGroupId) ||
      content.authenticatedData.byteLength !== 0 ||
      !isDefaultProposal(content.proposal)
    ) {
      throw new RemoteInvalidError("External proposal violates the DAVE profile");
    }

    if (content.proposal.proposalType === defaultProposalTypes.add) {
      const keyPackage = content.proposal.add.keyPackage;
      if (!hasDaveMemberKeyPackageProfile(keyPackage)) {
        throw new RemoteInvalidError("Add KeyPackage violates the DAVE profile");
      }
      const userId = memberIdFromLeaf(keyPackage.leafNode);
      if (!expected.has(userId)) {
        throw new RemoteInvalidError("Add does not match the authenticated roster");
      }
      return;
    }

    if (content.proposal.proposalType === defaultProposalTypes.remove) {
      const removed = getLeafNodeAt(state, content.proposal.remove.removed);
      const userId = memberIdFromLeaf(removed);
      if (!hasDaveMemberLeafProfile(removed) || userId === this.#selfUserId) {
        throw new RemoteInvalidError("Remove does not match the authenticated roster");
      }
      return;
    }

    throw new RemoteInvalidError("Only external Add and Remove are allowed");
  }

  #assertMemberCommit(message: MlsFramedMessage, state: ClientState): void {
    if (
      message.version !== protocolVersions.mls10 ||
      message.wireformat !== wireformats.mls_public_message
    ) {
      throw new RemoteInvalidError("Commit must be public MLS 1.0");
    }
    const content = message.publicMessage.content;
    if (
      content.contentType !== contentTypes.commit ||
      content.sender.senderType !== senderTypes.member ||
      content.epoch !== state.groupContext.epoch ||
      !equalBytes(content.groupId, this.#encodedGroupId) ||
      content.authenticatedData.byteLength !== 0
    ) {
      throw new RemoteInvalidError("Commit violates the DAVE profile");
    }

    if (content.commit.path !== undefined) {
      const oldLeaf = getLeafNodeAt(state, content.sender.leafIndex);
      const updatedLeaf = content.commit.path.leafNode;
      if (
        !hasDaveMemberLeafProfile(updatedLeaf) ||
        memberIdFromLeaf(oldLeaf) !== memberIdFromLeaf(updatedLeaf) ||
        !equalBytes(oldLeaf.signaturePublicKey, updatedLeaf.signaturePublicKey)
      ) {
        throw new RemoteInvalidError(
          "Commit changes the authenticated sender identity",
        );
      }
    }
  }

  #assertCommitReferences(message: MlsFramedMessage, state: ClientState): void {
    if (message.wireformat !== wireformats.mls_public_message) {
      throw new RemoteInvalidError("Commit is not public");
    }
    const content = message.publicMessage.content;
    if (content.contentType !== contentTypes.commit) {
      throw new RemoteInvalidError("Message is not a Commit");
    }

    const expected = new Set(Object.keys(state.unappliedProposals));
    const received = new Set<string>();
    for (const proposal of content.commit.proposals) {
      if (
        proposal.proposalOrRefType !== proposalOrRefTypes.reference ||
        proposal.reference.byteLength !== HASH_REFERENCE_BYTES
      ) {
        throw new RemoteInvalidError("Commit must contain only proposal references");
      }
      const key = bytesToBase64(proposal.reference);
      if (received.has(key)) {
        throw new RemoteInvalidError("Commit repeats a proposal reference");
      }
      received.add(key);
    }
    if (
      received.size === 0 ||
      received.size !== expected.size ||
      [...expected].some((reference) => !received.has(reference))
    ) {
      throw new RemoteInvalidError("Commit does not consume every cached proposal");
    }
  }

  async #deriveEpochSnapshot(
    state: ClientState,
    expected: ReadonlySet<string>,
  ): Promise<MlsEpochSnapshot> {
    this.#assertStateProfile(state, expected);
    const cipherSuite = this.#cipherSuite;
    if (cipherSuite === undefined) {
      throw new EngineStateError("MLS ciphersuite is unavailable");
    }

    const members: { baseSecret: Uint8Array; userId: string }[] = [];
    try {
      for (const leaf of getGroupMembers(state)) {
        const userId = memberIdFromLeaf(leaf);
        const baseSecret = await mlsExporter(
          state.keySchedule.exporterSecret,
          MEDIA_EXPORTER_LABEL,
          encodeSnowflakeLittleEndian(userId),
          MEDIA_BASE_SECRET_BYTES,
          cipherSuite,
        );
        if (baseSecret.byteLength !== MEDIA_BASE_SECRET_BYTES) {
          baseSecret.fill(0);
          throw new EngineStateError("MLS exporter returned the wrong length");
        }
        members.push({ baseSecret, userId });
      }
      return { epoch: state.groupContext.epoch, members };
    } catch (error) {
      for (const member of members) {
        member.baseSecret.fill(0);
      }
      throw error;
    }
  }

  #assertStateProfile(
    state: ClientState,
    expected: ReadonlySet<string>,
  ): void {
    this.#assertStateAnchor(state, this.#requireExternalSender());
    if (state.groupContext.epoch === 0n || state.groupActiveState.kind !== "active") {
      throw new RemoteInvalidError("MLS state is not an active media epoch");
    }

    const memberIds = new Set<string>();
    for (const leaf of getGroupMembers(state)) {
      if (!hasDaveMemberLeafProfile(leaf)) {
        throw new RemoteInvalidError("Member LeafNode violates the DAVE profile");
      }
      const userId = memberIdFromLeaf(leaf);
      if (memberIds.has(userId) || !expected.has(userId)) {
        throw new RemoteInvalidError("MLS members do not match the authenticated roster");
      }
      memberIds.add(userId);
    }
    if (!memberIds.has(this.#selfUserId)) {
      throw new RemoteInvalidError("The local member is absent from the MLS group");
    }
  }

  #assertStateAnchor(
    state: ClientState,
    sender: DaveExternalSender,
    epoch?: bigint,
  ): void {
    const groupContext = state.groupContext;
    if (
      groupContext.version !== protocolVersions.mls10 ||
      groupContext.cipherSuite !== DAVE_MLS_CIPHERSUITE ||
      !equalBytes(groupContext.groupId, this.#encodedGroupId) ||
      (epoch !== undefined && groupContext.epoch !== epoch)
    ) {
      throw new RemoteInvalidError("MLS GroupContext violates the DAVE profile");
    }
    if (groupContext.extensions.length !== 1) {
      throw new RemoteInvalidError("MLS group has unexpected extensions");
    }
    const extension = groupContext.extensions[0];
    if (
      extension === undefined ||
      !isDefaultExtension(extension) ||
      extension.extensionType !== defaultExtensionTypes.external_senders ||
      extension.extensionData.length !== 1
    ) {
      throw new RemoteInvalidError("MLS group has the wrong external sender");
    }
    const external = extension.extensionData[0];
    if (
      external === undefined ||
      !isDefaultCredential(external.credential) ||
      external.credential.credentialType !== defaultCredentialTypes.basic ||
      !daveExternalSendersEqual(
        {
          credentialIdentity: external.credential.identity,
          signaturePublicKey: external.signaturePublicKey,
        },
        sender,
      )
    ) {
      throw new RemoteInvalidError("MLS external sender anchor changed");
    }
  }

  #publishCurrent(state: OwnedState): void {
    const candidateState = this.#candidate?.state;
    clearOwnedState(this.#pendingGroup, state);
    clearOwnedState(this.#currentState, state);
    clearOwnedState(this.#proposalState, state);
    clearOwnedState(candidateState, state);
    this.#candidate?.commit.fill(0);
    if (this.#keyPackage !== undefined) {
      clearDavePrivateKeyPackage(this.#keyPackage.privatePackage);
    }

    this.#pendingGroup = undefined;
    this.#proposalState = undefined;
    this.#candidate = undefined;
    this.#keyPackage = undefined;
    this.#currentState = state;
  }

  #replaceProposalState(
    state: OwnedState,
    candidate: StagedCandidate,
  ): void {
    clearOwnedState(this.#proposalState, state);
    clearOwnedState(this.#candidate?.state, candidate.state);
    this.#candidate?.commit.fill(0);
    this.#proposalState = state;
    this.#candidate = candidate;
  }

  #clearGroupState(): void {
    clearOwnedState(this.#pendingGroup);
    clearOwnedState(this.#currentState);
    clearOwnedState(this.#proposalState);
    clearOwnedState(this.#candidate?.state);
    this.#candidate?.commit.fill(0);
    clearDaveExternalSender(this.#externalSender);

    this.#pendingGroup = undefined;
    this.#currentState = undefined;
    this.#proposalState = undefined;
    this.#candidate = undefined;
    this.#externalSender = undefined;
    this.#context = undefined;
  }

  #requireContext(): MlsContext {
    if (this.#context === undefined) {
      throw new EngineStateError("MLS engine has not been initialized");
    }
    return this.#context;
  }

  #requireExternalSender(): DaveExternalSender {
    if (this.#externalSender === undefined) {
      throw new EngineStateError("External sender is unavailable");
    }
    return this.#externalSender;
  }

  #assertStillOpen(): void {
    if (this.#closed) {
      throw new EngineStateError("MLS engine closed during an operation");
    }
  }
}

function accepted(output: Extract<MlsResult, { ok: true }>["output"]): MlsResult {
  return { ok: true, output };
}

function rejected(reason: Extract<MlsResult, { ok: false }>["reason"]): MlsResult {
  return { ok: false, reason };
}

/** Treats remote authentication failures as invalid protocol input. */
async function runRemoteCryptoOperation<T>(
  operation: () => Promise<T>,
): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof CryptoError) {
      throw new RemoteInvalidError("Remote MLS ciphertext is invalid");
    }
    throw error;
  }
}

function isFramedMessage(message: MlsMessage): message is MlsFramedMessage {
  return (
    message.wireformat === wireformats.mls_public_message ||
    message.wireformat === wireformats.mls_private_message
  );
}

function decodeCanonicalMessage(input: Uint8Array): MlsMessage {
  const decoded = decodeCanonicalMessageAt(input, 0);
  if (decoded.bytesRead !== input.byteLength) {
    throw new RemoteMalformedError("MLS message has trailing data");
  }
  return decoded.message;
}

function decodeCanonicalMessageAt(
  input: Uint8Array,
  offset: number,
): { bytesRead: number; message: MlsMessage } {
  const decoded = mlsMessageDecoder(input, offset);
  if (decoded === undefined || decoded[1] <= 0) {
    throw new RemoteMalformedError("MLS message could not be decoded");
  }
  const [message, bytesRead] = decoded;
  const canonical = encode(mlsMessageEncoder, message);
  const source = input.subarray(offset, offset + bytesRead);
  if (offset + bytesRead > input.byteLength || !equalBytes(canonical, source)) {
    throw new RemoteMalformedError("MLS message is not canonically encoded");
  }
  return { bytesRead, message };
}

function encodeBareWelcome(message: MlsWelcomeMessage): Uint8Array {
  const wrapped = encode(mlsMessageEncoder, message);
  if (
    wrapped.byteLength < WELCOME_HEADER.byteLength ||
    !equalBytes(wrapped.subarray(0, WELCOME_HEADER.byteLength), WELCOME_HEADER)
  ) {
    wrapped.fill(0);
    throw new EngineStateError("ts-mls emitted an invalid Welcome wrapper");
  }
  const bare = Uint8Array.from(wrapped.subarray(WELCOME_HEADER.byteLength));
  wrapped.fill(0);
  return bare;
}

/** Drops unused application keys while cloning private MLS state. */
function cloneOwnedState(state: ClientState): OwnedState {
  const backing = encode(clientStateEncoder, {
    ...state,
    historicalReceiverData: new Map(),
  });
  const decoded = clientStateDecoder(backing, 0);
  if (decoded === undefined || decoded[1] !== backing.byteLength) {
    backing.fill(0);
    throw new EngineStateError("Could not clone the private MLS state");
  }
  return { backing, value: decoded[0] };
}

function clearOwnedState(state: OwnedState | undefined, keep?: OwnedState): void {
  if (state !== undefined && state !== keep) {
    state.backing.fill(0);
  }
}

function clearStagedCandidate(candidate: StagedCandidate): void {
  candidate.commit.fill(0);
  candidate.state.backing.fill(0);
}

function clearEpochSnapshot(snapshot: MlsEpochSnapshot): void {
  for (const member of snapshot.members) {
    member.baseSecret.fill(0);
  }
}

function expectedRoster(
  values: readonly string[],
  selfUserId: string,
): ReadonlySet<string> {
  if (values.length > MAX_PROPOSALS) {
    throw new RemoteMalformedError("Authenticated roster is too large");
  }
  const result = new Set<string>();
  for (const value of values) {
    parseSnowflake(value);
    if (result.has(value)) {
      throw new RemoteInvalidError("Authenticated roster contains duplicates");
    }
    result.add(value);
  }
  result.add(selfUserId);
  return result;
}

function memberIdFromLeaf(leaf: LeafNode): string {
  if (
    !isDefaultCredential(leaf.credential) ||
    leaf.credential.credentialType !== defaultCredentialTypes.basic ||
    leaf.credential.identity.byteLength !== 8
  ) {
    throw new RemoteInvalidError("MLS member credential is not a snowflake");
  }
  return new DataView(
    leaf.credential.identity.buffer,
    leaf.credential.identity.byteOffset,
    8,
  )
    .getBigUint64(0)
    .toString();
}

function snapshotRemote(input: Uint8Array, maximum: number): Uint8Array {
  if (!(input instanceof Uint8Array) || input.byteLength > maximum) {
    throw new RemoteMalformedError("MLS payload exceeds its byte limit");
  }
  return Uint8Array.from(input);
}

function equalBytes(first: Uint8Array, second: Uint8Array): boolean {
  return (
    first.byteLength === second.byteLength && timingSafeEqual(first, second)
  );
}

function ownExternalSender(sender: DaveExternalSender): DaveExternalSender {
  return decodeDaveExternalSender(encodeDaveExternalSender(sender));
}

function clearDaveExternalSender(sender: DaveExternalSender | undefined): void {
  sender?.credentialIdentity.fill(0);
  sender?.signaturePublicKey.fill(0);
}

function collectByteArrays(...roots: readonly unknown[]): Set<Uint8Array> {
  const output = new Set<Uint8Array>();
  visitValues(roots, (value) => output.add(value));
  return output;
}

function clearByteArraysExcept(
  root: unknown,
  protectedBytes: ReadonlySet<Uint8Array>,
): void {
  visitValues([root], (value) => {
    if (!protectedBytes.has(value)) {
      value.fill(0);
    }
  });
}

function visitValues(
  roots: readonly unknown[],
  visit: (value: Uint8Array) => void,
): void {
  const seen = new WeakSet<object>();
  const pending = [...roots];
  while (pending.length > 0) {
    const value = pending.pop();
    if (value instanceof Uint8Array) {
      visit(value);
      continue;
    }
    if (typeof value !== "object" || value === null || seen.has(value)) {
      continue;
    }
    seen.add(value);
    if (value instanceof Map) {
      for (const [key, item] of value) {
        pending.push(key, item);
      }
    } else if (Array.isArray(value)) {
      pending.push(...value);
    } else {
      pending.push(...Object.values(value));
    }
  }
}
