import { timingSafeEqual } from "node:crypto";

import { p256 } from "@noble/curves/nist.js";
import {
  ciphersuites,
  defaultCredentialTypes,
  defaultPaddingConfig,
  generateKeyPackageWithKey,
  getCiphersuiteImpl,
  isDefaultCredential,
  protocolVersions,
  type AuthenticationService,
  type Capabilities,
  type ClientConfig,
  type Credential,
  type CredentialBasic,
  type KeyPackage,
  type KeyPackageEqualityConfig,
  type LeafNode,
  type Lifetime,
  type PrivateKeyPackage,
} from "ts-mls";

import { encodeSnowflakeBigEndian } from "../discord/snowflake.js";
import {
  daveExternalSendersEqual,
  decodeDaveExternalSender,
  encodeDaveExternalSender,
  type DaveExternalSender,
} from "./external-sender.js";

export const DAVE_MLS_CIPHERSUITE_NAME =
  "MLS_128_DHKEMP256_AES128GCM_SHA256_P256" as const;
export const DAVE_MLS_CIPHERSUITE =
  ciphersuites[DAVE_MLS_CIPHERSUITE_NAME];

const UINT64_MAX = 0xffff_ffff_ffff_ffffn;
const BASIC_CREDENTIAL_BYTES = 8;
const P256_UNCOMPRESSED_POINT_BYTES = 65;
const P256_UNCOMPRESSED_POINT_PREFIX = 0x04;

export interface DaveKeyPackage {
  readonly privatePackage: PrivateKeyPackage;
  readonly publicPackage: KeyPackage;
}

/** Uses the minimum DAVE capabilities. Default MLS types are not listed. */
export function createDaveMlsCapabilities(): Capabilities {
  return {
    credentials: [defaultCredentialTypes.basic],
    ciphersuites: [DAVE_MLS_CIPHERSUITE],
    extensions: [],
    proposals: [],
    versions: [protocolVersions.mls10],
  };
}

export function createDaveMlsLifetime(): Lifetime {
  return {
    notAfter: UINT64_MAX,
    notBefore: 0n,
  };
}

export function createDaveAuthenticationService(
  externalSender: DaveExternalSender,
): AuthenticationService {
  const expectedExternalSender = decodeDaveExternalSender(
    encodeDaveExternalSender(externalSender),
  );

  return Object.freeze({
    async validateCredential(
      credential: Credential,
      signaturePublicKey: Uint8Array,
    ): Promise<boolean> {
      if (!(signaturePublicKey instanceof Uint8Array)) {
        return false;
      }

      if (isDaveMemberCredential(credential, signaturePublicKey)) {
        return true;
      }

      return (
        isBasicCredential(credential) &&
        daveExternalSendersEqual(
          {
            credentialIdentity: credential.identity,
            signaturePublicKey,
          },
          expectedExternalSender,
        )
      );
    },
  });
}

export const daveKeyPackageEqualityConfig: KeyPackageEqualityConfig =
  Object.freeze<KeyPackageEqualityConfig>({
    compareKeyPackages(first, second): boolean {
      return credentialsEqual(
        first.leafNode.credential,
        second.leafNode.credential,
      );
    },
    compareKeyPackageToLeafNode(keyPackage, leafNode): boolean {
      return credentialsEqual(
        keyPackage.leafNode.credential,
        leafNode.credential,
      );
    },
  });

/**
 * Adds MLS dependency checks. The engine checks the group and roster before
 * publishing state. The gateway checks KeyPackage lifetimes.
 */
export function createDaveMlsClientConfig(): ClientConfig {
  return {
    keyPackageEqualityConfig: daveKeyPackageEqualityConfig,
    keyRetentionConfig: {
      maximumForwardRatchetSteps: 0,
      retainKeysForEpochs: 1,
      retainKeysForGenerations: 0,
    },
    lifetimeConfig: {
      maximumTotalLifetime: UINT64_MAX,
      validateLifetimeOnReceive: false,
    },
    paddingConfig: { ...defaultPaddingConfig },
  };
}

export function isDaveMemberCredential(
  credential: Credential,
  signaturePublicKey: Uint8Array,
): boolean {
  return (
    isBasicCredential(credential) &&
    credential.identity.byteLength === BASIC_CREDENTIAL_BYTES &&
    isValidUncompressedP256PublicKey(signaturePublicKey)
  );
}

export function hasDaveMemberLeafProfile(leafNode: LeafNode): boolean {
  const capabilities = leafNode.capabilities;

  return (
    leafNode.extensions.length === 0 &&
    isValidUncompressedP256PublicKey(leafNode.hpkePublicKey) &&
    isDaveMemberCredential(
      leafNode.credential,
      leafNode.signaturePublicKey,
    ) &&
    capabilities.versions.includes(protocolVersions.mls10) &&
    capabilities.ciphersuites.includes(DAVE_MLS_CIPHERSUITE) &&
    capabilities.credentials.includes(defaultCredentialTypes.basic) &&
    capabilities.extensions.every((type) => type > 5) &&
    capabilities.proposals.every((type) => type > 7)
  );
}

/** Peer lifetime and signature checks happen outside this shape check. */
export function hasDaveMemberKeyPackageProfile(
  keyPackage: KeyPackage,
): boolean {
  return (
    keyPackage.version === protocolVersions.mls10 &&
    keyPackage.cipherSuite === DAVE_MLS_CIPHERSUITE &&
    isValidUncompressedP256PublicKey(keyPackage.initKey) &&
    hasDaveMemberLeafProfile(keyPackage.leafNode)
  );
}

/**
 * ts-mls generates a compressed P256 point by default. DAVE needs an
 * uncompressed point. The engine owns the returned private keys.
 */
export async function generateDaveKeyPackage(
  selfUserId: string,
): Promise<DaveKeyPackage> {
  const signaturePrivateKey = p256.utils.randomSecretKey();
  let generated: DaveKeyPackage | undefined;
  let completed = false;

  try {
    const signaturePublicKey = p256.getPublicKey(signaturePrivateKey, false);
    const ciphersuite = await getCiphersuiteImpl(DAVE_MLS_CIPHERSUITE_NAME);
    generated = await generateKeyPackageWithKey({
      credential: {
        credentialType: defaultCredentialTypes.basic,
        identity: encodeSnowflakeBigEndian(selfUserId),
      },
      capabilities: createDaveMlsCapabilities(),
      lifetime: createDaveMlsLifetime(),
      extensions: [],
      signatureKeyPair: {
        publicKey: signaturePublicKey,
        signKey: signaturePrivateKey,
      },
      cipherSuite: ciphersuite,
      leafNodeExtensions: [],
    });

    assertGeneratedDaveKeyPackage(generated.publicPackage);
    completed = true;
    return generated;
  } finally {
    if (!completed) {
      if (generated === undefined) {
        signaturePrivateKey.fill(0);
      } else {
        clearDavePrivateKeyPackage(generated.privatePackage);
      }
    }
  }
}

export function clearDavePrivateKeyPackage(
  privatePackage: PrivateKeyPackage,
): void {
  privatePackage.hpkePrivateKey.fill(0);
  privatePackage.initPrivateKey.fill(0);
  privatePackage.signaturePrivateKey.fill(0);
}

function assertGeneratedDaveKeyPackage(keyPackage: KeyPackage): void {
  if (
    keyPackage.version !== protocolVersions.mls10 ||
    keyPackage.cipherSuite !== DAVE_MLS_CIPHERSUITE ||
    keyPackage.extensions.length !== 0 ||
    !hasDaveMemberKeyPackageProfile(keyPackage) ||
    keyPackage.leafNode.lifetime.notBefore !== 0n ||
    keyPackage.leafNode.lifetime.notAfter !== UINT64_MAX
  ) {
    throw new Error("ts-mls generated a KeyPackage outside the DAVE v1 profile");
  }

  const capabilities = keyPackage.leafNode.capabilities;
  if (
    capabilities.versions.length !== 1 ||
    capabilities.versions[0] !== protocolVersions.mls10 ||
    capabilities.ciphersuites.length !== 1 ||
    capabilities.ciphersuites[0] !== DAVE_MLS_CIPHERSUITE ||
    capabilities.credentials.length !== 1 ||
    capabilities.credentials[0] !== defaultCredentialTypes.basic ||
    capabilities.extensions.length !== 0 ||
    capabilities.proposals.length !== 0
  ) {
    throw new Error("ts-mls generated invalid DAVE v1 capabilities");
  }
}

function credentialsEqual(first: Credential, second: Credential): boolean {
  return (
    isBasicCredential(first) &&
    isBasicCredential(second) &&
    equalBytes(first.identity, second.identity)
  );
}

function isBasicCredential(
  credential: Credential,
): credential is CredentialBasic {
  return (
    isDefaultCredential(credential) &&
    credential.credentialType === defaultCredentialTypes.basic
  );
}

function equalBytes(first: Uint8Array, second: Uint8Array): boolean {
  return (
    first.byteLength === second.byteLength && timingSafeEqual(first, second)
  );
}

function isValidUncompressedP256PublicKey(publicKey: Uint8Array): boolean {
  if (
    !(publicKey instanceof Uint8Array) ||
    publicKey.byteLength !== P256_UNCOMPRESSED_POINT_BYTES ||
    publicKey[0] !== P256_UNCOMPRESSED_POINT_PREFIX
  ) {
    return false;
  }

  try {
    p256.Point.fromBytes(publicKey).assertValidity();
    return true;
  } catch {
    return false;
  }
}
