import type {
  ZkAuthRotateChallengeResponse,
  ZkAuthRotationSubmitRequest,
} from "@blockchain-mfa/shared";
import {
  decryptZkAuthEnvelope,
  encryptedFactorEnvelope,
  encryptFactorPayload,
  getEncryptionPublicKey,
  isRotatableZkAuthPayload,
} from "../wallet/factorEnvelope";
import {
  registerZkAuthOnChain,
  type WalletOperation,
} from "../wallet/mfaFlow";
import type { Eip1193Provider } from "../wallet/metamask";

export interface ZkAuthRotationAuthorization {
  provider: Eip1193Provider;
  account: string;
  operation?: WalletOperation;
}

export async function createZkAuthRotationSubmission(input: {
  authorization: ZkAuthRotationAuthorization;
  factorId: string;
  challenge: ZkAuthRotateChallengeResponse;
  token: string;
}): Promise<ZkAuthRotationSubmitRequest> {
  if (!/^\d{6}$/.test(input.token)) {
    throw new Error("Enter a six-digit authenticator code.");
  }

  const { provider, account, operation } = input.authorization;
  const payload = await decryptZkAuthEnvelope(
    provider,
    account,
    input.challenge.credentialEnvelope.ciphertext
  );
  if (!isRotatableZkAuthPayload(payload)) {
    throw new Error("This legacy zkAuth factor must be re-enrolled once before it can rotate.");
  }
  if (
    payload.merkleRoot !== input.challenge.currentRoot ||
    payload.baseStep !== input.challenge.currentBaseStep ||
    payload.epoch !== input.challenge.currentEpoch
  ) {
    throw new Error("Decrypted zkAuth payload does not match the rotation challenge.");
  }

  const { createZkAuthEpoch, generateZkAuthProofFromTree } = await import("./zkauth");
  const epoch = await createZkAuthEpoch(
    payload.totpSecret,
    input.challenge.nextBaseStep,
    input.challenge.nextEpoch
  );
  const publicKey = await getEncryptionPublicKey(provider, account);
  const credentialEnvelope = encryptedFactorEnvelope(encryptFactorPayload(publicKey, {
    version: 2,
    factorType: "zk_totp",
    walletAddress: account,
    merkleRoot: epoch.merkleRoot,
    baseStep: epoch.baseStep,
    treeJson: epoch.treeJson,
    totpSecret: payload.totpSecret,
    epoch: epoch.epoch,
  }));
  const generated = await generateZkAuthProofFromTree(epoch.treeJson, input.token, {
    merkleRoot: epoch.merkleRoot,
    nonce: input.challenge.nonce,
    timestep: input.challenge.timestep,
  });
  if (!generated) {
    throw new Error("The authenticator code is invalid for the new zkAuth epoch.");
  }
  const chainTxHash = await registerZkAuthOnChain(
    provider,
    account,
    input.challenge.enrollmentMetadata,
    epoch.merkleRoot,
    operation
  );

  return {
    factorId: input.factorId,
    rotationChallengeId: input.challenge.rotationChallengeId,
    newRoot: epoch.merkleRoot,
    newBaseStep: epoch.baseStep,
    newEpoch: epoch.epoch,
    timestep: generated.timestep,
    proof: generated.proof,
    credentialEnvelope,
    ...(chainTxHash ? { chainTxHash } : {}),
  };
}
