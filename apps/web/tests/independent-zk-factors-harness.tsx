import React from "react";
import { createRoot, type Root } from "react-dom/client";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { I18nProvider } from "../src/hooks/useI18n";
import { factorApi } from "../src/api";
import { EnrollZkAuthPage, type EnrollZkAuthServices } from "../src/pages/EnrollZkAuthPage";
import { EnrollZkPassPage, type EnrollZkPassServices } from "../src/pages/EnrollZkPassPage";
import { ForgotPasswordPage, type ForgotPasswordServices } from "../src/pages/ForgotPasswordPage";
import { LoginPage, type IndependentLoginServices } from "../src/pages/LoginPage";
import { SecurityPage } from "../src/pages/SecurityPage";

const proof = {
  pi_a: ["0", "0"] as [string, string],
  pi_b: [["0", "0"], ["0", "0"]] as [[string, string], [string, string]],
  pi_c: ["0", "0"] as [string, string],
  pub_signals: ["1", "2", "3", "4"],
};
const credentialEnvelope = {
  ciphertext: "encrypted-factor",
  scheme: "x25519-xsalsa20-poly1305" as const,
  version: 1 as const,
};
const walletAddress = "0x1111111111111111111111111111111111111111";

declare global {
  interface Window {
    __independentZkHarness?: IndependentZkHarnessState;
  }
}

interface IndependentZkHarnessState {
  calls: string[];
  /** Kept out of `calls` so prefetching does not perturb the pinned call orders. */
  prefetched: string[];
  enrollments: unknown[];
  resets: unknown[];
  resetConfirmation?: unknown;
  resolveFactorList?: () => void;
  showEnrollmentFactorStatus?: (status: FactorInfo["status"]) => void;
}

let root: Root | null = null;

function state() {
  const value: IndependentZkHarnessState = { calls: [], prefetched: [], enrollments: [], resets: [] };
  window.__independentZkHarness = value;
  return value;
}

function render(element: React.ReactElement, { strictMode = false } = {}) {
  root?.unmount();
  document.body.innerHTML = '<div id="independent-zk-harness"></div>';
  root = createRoot(document.getElementById("independent-zk-harness")!);
  rerender(element, { strictMode });
}

function rerender(element: React.ReactElement, { strictMode = false } = {}) {
  const content = <MemoryRouter><I18nProvider>{element}</I18nProvider></MemoryRouter>;
  root?.render(strictMode ? <React.StrictMode>{content}</React.StrictMode> : content);
}

function LocationProbe() {
  return <div data-testid="location">{useLocation().pathname}</div>;
}

const factor = (id: string, type: "zk_passwordless" | "zk_totp") => ({
  id,
  type,
  status: "active",
  label: type === "zk_passwordless" ? "ZKPass" : "zkAuth",
  walletBound: true,
  confirmedAt: null,
  createdAt: "2026-07-11T00:00:00.000Z",
} as const);

type EnrollmentFactorScenario = {
  factorStatus?: FactorInfo["status"] | "none";
  listFailures?: number;
  postSuccessListFailures?: number;
  deferFirstList?: boolean;
  firstListStatus?: FactorInfo["status"] | "none";
  strictMode?: boolean;
};

function enrollmentFactor(
  type: FactorInfo["type"],
  status: FactorInfo["status"]
): FactorInfo {
  return {
    id: `${type}-factor`,
    type,
    status,
    label: type === "zk_passwordless" ? "ZKPass" : "zkAuth",
    walletBound: true,
    confirmedAt: status === "active" ? "2026-07-12T00:00:00.000Z" : null,
    createdAt: "2026-07-12T00:00:00.000Z",
  };
}

export function mountLogin(mode: "both" | "zkpass" | "expired" | "stale-code") {
  const harness = state();
  const services: IndependentLoginServices = {
    login: async () => ({
      status: "requires_mfa",
      challengeId: "11111111-1111-4111-8111-111111111111",
      walletChainId: 300,
      factors: mode === "both"
        ? [factor("zkpass", "zk_passwordless"), factor("zkauth", "zk_totp")]
        : mode === "expired" || mode === "stale-code"
          ? [factor("zkauth", "zk_totp")]
          : [factor("zkpass", "zk_passwordless")],
      expiresAt: "2026-07-11T01:00:00.000Z",
    }),
    authorize: async () => {
      harness.calls.push("wallet:login");
      return { provider: {} as any, account: walletAddress, walletProofToken: "wallet-login-proof", operation: { run: (work: () => Promise<unknown>) => work(), dispose: () => harness.calls.push("wallet.dispose") } as any };
    },
    zkpassChallenge: async () => { harness.calls.push("zkpass.challenge"); return { nonce: "1", uid: "550e8400-e29b-41d4-a716-446655440099", commitment: "1", credentialEnvelope, provingKeyURI: "", circuitWasmURI: "", expiresAt: "" }; },
    zkpassVerify: async () => { harness.calls.push("zkpass.verify"); return { status: "authenticated", accessToken: "token", user: { id: "user", email: "user@example.test", displayName: "User", roles: ["member"], mfaEnabled: true, createdAt: "", lastLoginAt: null } }; },
    zkauthChallenge: async () => {
      harness.calls.push("zkauth.challenge");
      if (mode === "expired") {
        return {
          mode: "rotate",
          rotationChallengeId: "22222222-2222-4222-8222-222222222222",
          nonce: "2",
          timestep: 3,
          currentRoot: "4",
          currentBaseStep: 3,
          currentEpoch: 0,
          nextBaseStep: 2,
          nextEpoch: 1,
          continuityStep: 17,
          continuityMode: "sampled",
          payloadVersion: 2,
          credentialEnvelope,
          expiresAt: "",
        };
      }
      return { mode: "verify", nonce: "2", timestep: 3, merkleRoot: "4", baseStep: 3, epoch: 0, payloadVersion: 1, credentialEnvelope, expiresAt: "" };
    },
    zkauthVerify: async () => { harness.calls.push("zkauth.verify"); return { status: "authenticated", accessToken: "token", user: { id: "user", email: "user@example.test", displayName: "User", roles: ["member"], mfaEnabled: true, createdAt: "", lastLoginAt: null } }; },
    resetFactors: async (data) => { harness.calls.push("recovery.reset"); harness.resets.push(data); return { status: "factors_reset" }; },
    zkauthRotateAndVerify: async () => { harness.calls.push("zkauth.rotate-verify"); return { status: "authenticated", accessToken: "token", user: { id: "user", email: "user@example.test", displayName: "User", roles: ["member"], mfaEnabled: true, createdAt: "", lastLoginAt: null } }; },
    decryptZkPass: async () => { harness.calls.push("wallet:decrypt-zkpass"); return { version: 1, factorType: "zk_passwordless", walletAddress, uid: "550e8400-e29b-41d4-a716-446655440099", secret: "1", commitment: "1" }; },
    decryptZkAuth: async () => { harness.calls.push("wallet:decrypt-zkauth"); return { version: 1, factorType: "zk_totp", walletAddress, merkleRoot: "4", baseStep: 3, treeJson: "{}" }; },
    buildZkPassProof: async () => { harness.calls.push("zkpass.proof"); return proof; },
    // Records intent only — the real implementation would pull in the megabyte
    // vendor chunks, which a harness run has no reason to download.
    prefetchProver: (factorType) => { harness.prefetched.push(factorType); },
    // Returning null is how the real prover reports "this code matches no
    // timestep in the challenge window" — the failure the progress list must
    // attribute to the proof step rather than to the wallet.
    buildZkAuthProof: async () => {
      harness.calls.push("zkauth.proof");
      return mode === "stale-code" ? null : { proof, timestep: 3 };
    },
    buildZkAuthRotation: async (_authorization, factorId, challenge) => {
      harness.calls.push("zkauth.rotation");
      return {
        factorId,
        rotationChallengeId: challenge.rotationChallengeId,
        newRoot: "5",
        newBaseStep: challenge.nextBaseStep,
        newEpoch: challenge.nextEpoch,
        timestep: challenge.timestep,
        proof,
        continuityProof: proof,
        credentialEnvelope,
      };
    },
  };
  render(<LoginPage services={services} onLogin={() => harness.calls.push("onLogin")} />);
}

const authorization = { provider: {} as any, account: walletAddress, walletProofToken: "wallet-proof" };

function createEnrollmentBase(
  factorType: "zk_passwordless" | "zk_totp",
  options: EnrollmentFactorScenario,
) {
  const harness = state();
  let failuresRemaining = options.listFailures ?? 0;
  let postSuccessFailuresRemaining = options.postSuccessListFailures ?? 0;
  let factorStatus: FactorInfo["status"] | "none" = options.factorStatus ?? "none";
  let listCalls = 0;
  let resolveFirstList = () => {};
  const firstListReady = new Promise<void>((resolve) => {
    resolveFirstList = resolve;
  });
  if (options.deferFirstList) harness.resolveFactorList = resolveFirstList;

  const baseServices = {
    listFactors: async () => {
      harness.calls.push("factors.list");
      const callNumber = ++listCalls;
      if (callNumber === 1 && options.deferFirstList) {
        await firstListReady;
        harness.calls.push("factors.list:deferred-resolved");
      }
      if (failuresRemaining > 0) {
        failuresRemaining--;
        throw new Error("factor status unavailable");
      }
      if (factorStatus === "active" && postSuccessFailuresRemaining > 0) {
        postSuccessFailuresRemaining--;
        throw new Error("factor status unavailable");
      }
      const responseStatus = callNumber === 1
        ? options.firstListStatus ?? factorStatus
        : factorStatus;
      return {
        factors: responseStatus === "none"
          ? []
          : [enrollmentFactor(factorType, responseStatus)],
        mfaRequired: responseStatus === "active",
      };
    },
    authorize: async () => {
      harness.calls.push("wallet:enroll");
      return {
        ...authorization,
        operation: { dispose: () => harness.calls.push("wallet.dispose") },
      } as any;
    },
    enrollmentMetadata: async () => { harness.calls.push("enrollment.metadata"); return factorApi.enrollmentMetadata(); },
  };

  const setFactorStatus = (status: FactorInfo["status"] | "none") => { factorStatus = status; };

  return { harness, baseServices, setFactorStatus };
}

export function mountZkPassEnrollment(options: EnrollmentFactorScenario = {}) {
  const { harness, baseServices, setFactorStatus } = createEnrollmentBase("zk_passwordless", options);
  const services: EnrollZkPassServices = {
    ...baseServices,
    enrollmentChallenge: async () => {
      harness.calls.push("zkpass.enrollment-challenge");
      return { enrollmentId: "enrollment-challenge", uid: "550e8400-e29b-41d4-a716-446655440099", nonce: "4", expiresAt: "2026-07-11T01:00:00.000Z" };
    },
    generateSecret: () => { harness.calls.push("zkpass.secret"); return "1"; },
    buildProof: async () => { harness.calls.push("zkpass.proof"); return { commitment: "1", proof }; },
    encrypt: async () => { harness.calls.push("wallet:encrypt-zkpass"); return credentialEnvelope; },
    registerOnChain: async () => { harness.calls.push("zkpass.transaction"); return `0x${"a".repeat(64)}`; },
    enroll: async (data) => {
      harness.calls.push("zkpass.enroll");
      harness.enrollments.push(data);
      setFactorStatus("active");
      return { factorId: "factor", status: "active" };
    },
  };
  render(<Routes>
    <Route path="/" element={<EnrollZkPassPage services={services} />} />
    <Route path="/security" element={<LocationProbe />} />
  </Routes>, options);
}

export function mountZkAuthEnrollment(options: EnrollmentFactorScenario & {
  confirmationMode?: "success" | "retry";
  recoveryCodes?: string[];
} = {}) {
  const { harness, baseServices, setFactorStatus } = createEnrollmentBase("zk_totp", options);
  let confirmationAttempts = 0;
  const services: EnrollZkAuthServices = {
    ...baseServices,
    createArtifacts: async () => { harness.calls.push("zkauth.artifacts"); return { treeJson: "{}", merkleRoot: "2", baseStep: 3, totpSecret: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", epoch: 0, otpauthUri: "otpauth://test", qrCode: "data:image/png;base64,AA==" }; },
    encrypt: async () => { harness.calls.push("wallet:encrypt-zkauth"); return credentialEnvelope; },
    registerOnChain: async () => { harness.calls.push("zkauth.transaction"); return `0x${"b".repeat(64)}`; },
    enroll: async (data) => { harness.calls.push("zkauth.enroll"); harness.enrollments.push(data); return { factorId: "factor", status: "pending", confirmationNonce: "4" as any }; },
    buildProof: async () => { harness.calls.push("zkauth.proof"); return { proof, timestep: 3 }; },
    confirm: async () => {
      confirmationAttempts++;
      harness.calls.push(`zkauth.confirm:${confirmationAttempts}`);
      if (options.confirmationMode === "retry" && confirmationAttempts === 1) throw new Error("invalid confirmation");
      setFactorStatus("active");
      return options.recoveryCodes ? { status: "active", recoveryCodes: options.recoveryCodes } : { status: "active" };
    },
  };
  const enrollmentRoutes = () => <Routes>
    <Route path="/" element={<EnrollZkAuthPage services={{
      ...services,
      listFactors: () => services.listFactors(),
    }} />} />
    <Route path="/security" element={<LocationProbe />} />
  </Routes>;
  harness.showEnrollmentFactorStatus = (status) => {
    setFactorStatus(status);
    rerender(enrollmentRoutes(), options);
  };
  render(enrollmentRoutes(), options);
}

export function mountForgotPassword(includeDevOtp = true) {
  const harness = state();
  const services: ForgotPasswordServices = {
    request: async () => {
      harness.calls.push("password-reset.request");
      return includeDevOtp ? { status: "accepted", devOtp: "123456" } : { status: "accepted" };
    },
    confirm: async (data) => { harness.calls.push("password-reset.confirm"); harness.resetConfirmation = data; return { status: "password_reset" }; },
  };
  render(<ForgotPasswordPage services={services} />);
}

export function mountSecurity() {
  state();
  render(<Routes>
    <Route path="/" element={<SecurityPage />} />
    <Route path="/enroll/zkpass" element={<LocationProbe />} />
    <Route path="/enroll/zkauth" element={<LocationProbe />} />
  </Routes>);
}

export function unmountHarness() {
  root?.unmount();
  root = null;
}
