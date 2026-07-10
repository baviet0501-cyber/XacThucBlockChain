import React from "react";
import { createRoot } from "react-dom/client";
import { useWalletMfaFactorState } from "../src/hooks/useWalletMfaFactorState";

function WalletMfaFactorStateProbe() {
  const { factors, state, loading, error } = useWalletMfaFactorState();

  return (
    <output
      data-testid="wallet-mfa-factor-state"
      data-loading={String(loading)}
      data-error={String(error)}
      data-factor-ids={factors.map((factor) => factor.id).join(",")}
    >
      {state}
    </output>
  );
}

export function mountWalletMfaFactorStateProbe() {
  const host = document.createElement("div");
  host.id = "wallet-mfa-factor-state-probe";
  document.body.append(host);
  createRoot(host).render(
    <React.StrictMode>
      <WalletMfaFactorStateProbe />
    </React.StrictMode>,
  );
}
