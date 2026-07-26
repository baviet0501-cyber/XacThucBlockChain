import {
  ZK_TOTP_SKEW_STEPS,
  type ZkAuthRotateChallengeResponse,
  type ZkAuthRotationSubmitRequest,
} from "@blockchain-mfa/shared";
import { currentServerTimestep } from "../lib/serverClock";
import {
  decryptZkAuthEnvelope,
  encryptedFactorEnvelope,
  encryptFactorPayload,
  getEncryptionPublicKey,
  isRotatableZkAuthPayload,
} from "../wallet/factorEnvelope";
import type { WalletOperation } from "../wallet/mfaFlow";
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

  const { provider, account } = input.authorization;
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
    throw new Error("This zkAuth factor was updated in another session while the rotation was in progress. Reload the page and try again.");
  }

  const { createZkAuthEpoch, proveZkAuthLeaf, proveZkAuthSampledLeaf } = await import("./zkauth");

  // Legacy envelopes carried the serialized tree; new ones rebuild it from the
  // secret at the payload's own baseStep — deterministic, ~40 ms at depth 8.
  const currentTreeJson = payload.treeJson
    ?? (await createZkAuthEpoch(payload.totpSecret, payload.baseStep, payload.epoch)).treeJson;

  // Prove we hold the epoch that is being retired, before spending any gas on
  // the new one. While the epoch is live the typed code is itself a leaf; once
  // it has expired the server names a leaf and we derive its code from the
  // decrypted secret.
  const continuity = input.challenge.continuityMode === "live"
    ? await proveZkAuthLeaf(currentTreeJson, input.token, {
        merkleRoot: input.challenge.currentRoot,
        nonce: input.challenge.nonce,
        steps: [
          input.challenge.continuityStep,
          input.challenge.continuityStep - 1,
          input.challenge.continuityStep + 1,
        ],
      })
    : await proveZkAuthSampledLeaf(
        currentTreeJson,
        payload.totpSecret,
        input.challenge.continuityStep,
        input.challenge.currentRoot,
        input.challenge.nonce
      );
  if (!continuity) {
    throw new Error(
      input.challenge.continuityMode === "live"
        ? "Too much time passed between reading the code and finishing the MetaMask prompts, or this device's clock is out of sync. Enter the code currently showing and retry."
        : "Could not prove the currently enrolled zkAuth epoch — unlock this factor with the bound MetaMask account, or it may have rotated in another session. If neither applies, revoke and re-enroll."
    );
  }

  const epoch = await createZkAuthEpoch(
    payload.totpSecret,
    input.challenge.nextBaseStep,
    input.challenge.nextEpoch
  );
  const publicKey = await getEncryptionPublicKey(provider, account);
  // No treeJson in the re-encrypted envelope either — see the enrollment path.
  const credentialEnvelope = encryptedFactorEnvelope(encryptFactorPayload(publicKey, {
    version: 2,
    factorType: "zk_totp",
    walletAddress: account,
    merkleRoot: epoch.merkleRoot,
    baseStep: epoch.baseStep,
    totpSecret: payload.totpSecret,
    epoch: epoch.epoch,
  }));
  // Centered on the server clock at PROOF time, not the challenge's frozen
  // timestep — the API accepts the same re-anchored window, so slow wallet
  // prompts no longer invalidate a correct code.
  const submitStep = currentServerTimestep();
  const newEpochSteps = [submitStep];
  for (let offset = 1; offset <= ZK_TOTP_SKEW_STEPS; offset++) {
    newEpochSteps.push(submitStep - offset, submitStep + offset);
  }
  const generated = await proveZkAuthLeaf(epoch.treeJson, input.token, {
    merkleRoot: epoch.merkleRoot,
    nonce: input.challenge.nonce,
    steps: newEpochSteps,
  });
  if (!generated) {
    throw new Error("The code no longer matches the current time window — the MetaMask prompts may have taken too long, or this device's clock is out of sync. Enter the code currently showing and retry.");
  }

  // No chain write here: the registry holds the enrollment anchor, and the
  // continuity proof above is what authorizes this epoch transition.
  return {
    factorId: input.factorId,
    rotationChallengeId: input.challenge.rotationChallengeId,
    newRoot: epoch.merkleRoot,
    newBaseStep: epoch.baseStep,
    newEpoch: epoch.epoch,
    timestep: generated.timestep,
    proof: generated.proof,
    continuityProof: continuity.proof,
    credentialEnvelope,
  };
}
