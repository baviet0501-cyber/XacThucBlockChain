# Demo script: testnet blockchain MFA

Primary mode: zkSync Era Sepolia/testnet, `BLOCKCHAIN_MODE=strict`, `ZKPASS_PROOF_MODE=real`.
Fallback mode: simulated chain only if testnet RPC/faucet/explorer is down or required strict env is unavailable.

## Preflight commands

```bash
npm install
npm run db:generate
npm run build:contracts
npm run lint
npm run test
npm run test:browser
npm run test:contracts
npm run zk:test:zkauth
npm run build
npm run release:preflight
```

Before `release:preflight`, env must contain:

- `apps/api/.env`: `BLOCKCHAIN_MODE=strict`, `ZKPASS_PROOF_MODE=real`, strict secrets, copied contract addresses, `RPC_URL`, and `PRIVATE_KEY`.
- `apps/web/.env`: keep `VITE_ZKPASS_REAL_PROOFS=true` for both primary testnet and real-proof simulated rehearsal. Use `false` only for a clearly labelled secondary stub demo that is not accepted as proof evidence.
- `apps/contracts/.env`: `WALLET_PRIVATE_KEY`.
- Run `npm run deploy:zksync -w apps/contracts` first to generate `apps/contracts/deployments/<network>.api.env`, then copy contract addresses from it. If that env file is missing, copy addresses from `apps/contracts/deployments/<network>.json`. Keep RPC URL and private key values consistent across API/contracts env.
- Do not claim Groth16 proof verification happens on-chain in current prototype. API verifies Groth16 with `snarkjs`; contracts store/verify audit hashes, commitments and Merkle roots. `MerkleRootRegistry` verifies Merkle membership only.

Current zkSync Sepolia deployment (chain ID 300):

- `AuthAuditTrail`: `0x4350902ebA12DE31463914C9b86702DE52612dFe`
- `CommitmentRegistry`: `0x08530699f798Fdb3B7f9edaaE6c8A5AfDFa2626c`
- `MerkleRootRegistry`: `0x5e6c0633325a7159759B8D73b62Ac920eEF6A056`

Explorer source verification is currently pending because the local zkSync
plugin returned `No chunk id map found`; deployment receipts and RPC bytecode
checks succeeded.

## Demo path

1. Start API and web with strict blockchain env.
2. Open web app and register a new user.
3. Enroll ZKPass/passwordless factor; show commitment registration on testnet via `CommitmentRegistry` address.
4. Enroll zkAuth factor; show Merkle root registration on testnet via `MerkleRootRegistry` address.
5. Log out, then log in with password.
6. Complete MFA challenge with ZKPass or zkAuth.
7. Repeat once with a wrong ZKPass passphrase and show HTTP 401; capture only sanitized request keys to prove the passphrase/private key/tree never enters Network payloads.
8. Open audit dashboard; show auth event anchored by `AuthAuditTrail` and transaction/hash state.
9. Revoke MFA factor; show on-chain commitment/root inactive and next verification blocked or falls back to another active factor.

Before any funded testnet run, rotate the wallet key if it has appeared in
terminal, browser, chat or test output. Never reuse a disclosed key.

## Fallback if testnet RPC fails

If zkSync Sepolia RPC/faucet/explorer is unavailable during demo or `npm run release:preflight` fails because required strict env is missing:

```bash
# apps/api/.env
BLOCKCHAIN_MODE=simulated
ZKPASS_PROOF_MODE=real

# apps/web/.env
VITE_ZKPASS_REAL_PROOFS=true
```

Then restart API/web and repeat the same user flow. Only blockchain writes are
simulated; ZKPass and zkAuth still generate real browser Groth16 proofs. Verify
that `/v1/health` reports `blockchain: "simulated"` before enrolling or
revoking a factor. Say explicitly that the run is not testnet-backed and return
to strict mode after RPC/env recovers. Keep the zkAuth explanation precise:
the proof shows membership in a Merkle tree derived from TOTP codes;
HMAC-SHA1/TOTP is not computed inside the circuit.
