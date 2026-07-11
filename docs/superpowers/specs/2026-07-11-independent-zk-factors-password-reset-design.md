# Independent ZK Factors and Password Reset Design

## Goal

Replace the mandatory wallet-MFA chain with two independently enrolled ZK factors. Registration and password login work without MFA until a user enables one or more ZK factors. A password login with active factors asks the user to select exactly one factor. Replace lost-wallet recovery and wallet rebind with a development-only password-reset OTP flow.

## Scope

- Register an account with email and password only; no wallet enrollment token, ZK enrollment, or MFA challenge is created during registration.
- Require a normal password login before a user can access Security settings and enroll a factor.
- Provide separate ZKPass and zkAuth enrollment, verification, status, and revocation flows.
- Bind each enrolled ZK factor to the account's MetaMask wallet and scope its on-chain record to that wallet.
- At password login, request one selected active factor, never a fixed ZKPass-to-zkAuth chain.
- Replace lost-wallet recovery/rebind UI and API routes with password reset through a hashed, one-time OTP.
- Simulate OTP delivery only in development. Production never returns an OTP in an API response.

## Non-goals

- Do not send real email in this iteration.
- Do not create a high-assurance mode that requires both ZK factors.
- Do not change contract ABIs or deploy a new contract set for this feature.
- Do not migrate the database to Supabase in this iteration.

## User Experience

### Registration and password login

1. Registration validates email, display name, and password, then creates the account with no active factors and no application session.
2. The browser redirects to the password login page after registration.
3. A password login for an account without active ZK factors creates a standard authenticated session.
4. A password login for an account with one active ZK factor creates a pending MFA challenge that names that factor.
5. A password login for an account with both active ZK factors creates a pending MFA challenge and shows two choices: ZKPass and zkAuth.
6. The selected proof alone completes the challenge and creates a session marked as password plus one factor.

### Independent factor management

The authenticated Security page presents independent ZKPass and zkAuth cards. Each card shows enrollment status and its own action.

- ZKPass enrollment creates and verifies a ZKPass proof, stores its commitment, and registers the commitment for the MetaMask address on-chain.
- zkAuth enrollment creates the TOTP secret and Merkle tree locally, verifies a zkAuth proof, stores only the root, and registers that root for the same MetaMask address on-chain.
- The first ZK factor enrollment creates the account's wallet binding. Later factor enrollment must prove control of the same wallet address.
- Each factor can be revoked on its own with a fresh proof from the bound MetaMask wallet. Factor revocation is independent; it does not revoke the other factor or require recovery codes.
- There is no lost-wallet recovery, wallet rebind, recovery setup token, recovery challenge, or recovery route. A lost bound wallet cannot be replaced by this application flow.

### Separate protocol routes

The API exposes separate authenticated enrollment routes and separate login verification routes. The browser does not redirect either protocol to a shared wallet-MFA wizard.

| Concern | ZKPass | zkAuth |
| --- | --- | --- |
| Enrollment | authenticated ZKPass challenge and proof submission | authenticated zkAuth challenge, local tree generation, and proof submission |
| On-chain value | commitment scoped to wallet | Merkle root scoped to wallet |
| Login choice | ZKPass proof verifies selected MFA challenge | zkAuth proof verifies selected MFA challenge |
| Revocation | wallet-signed commitment revoke | wallet-signed root revoke |

## Password Reset OTP

1. `POST /auth/password-reset/request` accepts an email address and always returns a generic accepted response.
2. For a matching account, the API creates a cryptographically random six-digit OTP, stores only its hash with a ten-minute expiry and five-attempt limit, and invalidates prior unused OTPs for that user.
3. In development only, the response includes `devOtp`; the web UI renders it as an explicitly labeled development simulation. Server logs may record the code only in development.
4. `POST /auth/password-reset/confirm` accepts email, OTP, and a new password. It atomically consumes a valid OTP, replaces the password hash, and revokes every active session for that user.
5. In production, `devOtp` is omitted. An email-delivery adapter is the only later replacement required for SMTP, Resend, SendGrid, or Supabase.

## Data Model

Add a Prisma password-reset record with `id`, `userId`, `otpHash`, `expiresAt`, `attempts`, `consumedAt`, and `createdAt`, indexed by `userId` and expiration. The record never stores an OTP in plaintext.

Keep a lightweight wallet binding for the one account wallet used to scope factor records. Remove the recovery/rebind behaviors from API and UI; legacy recovery data remains unreachable rather than being exposed by a new migration.

## Security Rules

- Password reset responses do not reveal whether an email exists.
- OTPs use a secure random generator, a password-hash algorithm, expiry, one-time consumption, and an atomic attempt counter.
- Development OTP disclosure is guarded by the server development environment and has no production fallback.
- The selected login factor must belong to the challenge user, be active, match the challenge nonce, and be active on-chain before a session is issued.
- A wallet signature is required for every factor enroll or revoke operation and must match the stored wallet binding.
- Password reset revokes sessions but does not enroll, remove, or bypass ZK factors.

## Tests

- Registration creates a password-only account without a wallet binding, factor, MFA challenge, or session.
- Password-only login succeeds when no ZK factor is active.
- Login with one factor requires only that factor.
- Login with both factors presents both choices and accepts ZKPass alone or zkAuth alone in separate tests.
- Factor enrollment and revocation validate the same wallet address but do not require the other ZK factor.
- All lost-wallet recovery and rebind endpoints return not found after removal.
- Password-reset request avoids user enumeration; OTP expiry, retry limit, replay rejection, successful password replacement, session revocation, and development-only OTP disclosure are covered.
- Browser tests cover independent Security page actions, the factor picker, and the forgot-password screens.

## Future Supabase Transition

Supabase supplies a PostgreSQL `DATABASE_URL`, so Prisma data access remains the same. The OTP record continues to live in the database. Replacing development delivery only requires an email adapter that sends the generated OTP; it does not change OTP generation, verification, session revocation, ZK proof handling, or on-chain wallet scope.
