# Dashboard Wallet MFA Status Design

**Date:** 2026-07-10  
**Status:** Approved by user

## Problem

The authenticated sidebar exposes separate `TOTP` and `MFA ví` enrollment links. Both links navigate to `/enroll/wallet-mfa`. For an account whose wallet-bound ZKPass and zkAuth factors are already active, this incorrectly shows the enrollment wizard again instead of the account's current security state.

The wallet MFA mechanism is atomic: ZKPass and zkAuth/TOTP are registered, activated, recovered, and rebound as one wallet-bound pair. The authenticated UI must represent that pair as one feature rather than two independent enrollment actions.

## Goals

- Replace the duplicate authenticated `TOTP` and `MFA ví` sidebar entries with one `MFA ví` entry.
- Show a compact Wallet MFA status card in the main Dashboard.
- Display `Đã xác thực` only when both wallet-bound factors are active:
  - `zk_passwordless`;
  - `zk_totp`.
- Route active users back to the Dashboard status card instead of reopening enrollment.
- Preserve enrollment access for accounts that do not have an active wallet-bound pair.
- Route incomplete, pending, or failed pairs to Security for retry/recovery rather than creating a competing enrollment.

## Non-goals

- No changes to circuits, contracts, wallet encryption, SIWE, API proof verification, or recovery state machines.
- No standalone TOTP enrollment. Google Authenticator remains the zkAuth component of Wallet MFA.
- No new wallet-address API field. The card shows the factor pair and required chain without expanding the API response.
- No individual revoke action for wallet-bound ZKPass or zkAuth.

## User Experience

### Sidebar

The authenticated sidebar contains one factor item:

```text
MFA ví
```

Selecting it navigates to the canonical resolver route `/wallet-mfa`.

- Active pair: resolver redirects to `/?focus=wallet-mfa`; Dashboard scrolls to and visually focuses the Wallet MFA card.
- No wallet-bound pair: application redirects to `/enroll/wallet-mfa`.
- Pending, failed, or partial pair: application redirects to `/security`. Pending chain writes remain on the polling/reconciliation view; failed or partial pairs offer recovery/rebind and never loop back into enrollment.

Legacy deep links (`/enroll/totp`, `/enroll/zkpass`, `/enroll/zkauth`, and `/zkpass`) retain safe canonical routing but must not reopen enrollment for an active wallet-bound pair.

### Dashboard Card

The existing Dashboard factor data is the source of truth. The card appears in the authentication-factor area and contains:

```text
MFA ví                                  Đã xác thực
MetaMask + zkSync Era Sepolia (chain 300)

ZKPass                                  Active
zkAuth / Google Authenticator           Active

[Quản lý bảo mật]
```

The card uses the existing factor-list response and does not display secret, ciphertext, proof, tree, TOTP, recovery code, or wallet signature data.

### Dashboard Actions

The current `Đăng ký MFA` and `Thêm` actions become state-aware:

- Active pair: focus the Wallet MFA card or open Security.
- No wallet-bound pair: open the enrollment wizard.
- Pending/failed/partial pair: open Security.

The `Quản lý bảo mật` action always opens `/security`.

### Enrollment Route Guard

An authenticated visit to `/enroll/wallet-mfa` first resolves factor state:

- Both wallet-bound factors active: redirect to `/?focus=wallet-mfa`.
- Any wallet-bound factor pending, failed, partial, or in recovery: redirect to `/security`.
- No wallet-bound pair: render `EnrollWalletMfaPage`.

Unauthenticated setup-token enrollment keeps the existing behavior and is not affected by this guard.

## State Model

The web client derives one presentation state from `FactorInfo[]`:

- `active`: wallet-bound `zk_passwordless` and wallet-bound `zk_totp` both have status `active`.
- `absent`: neither wallet-bound type exists.
- `attention`: every other wallet-bound combination returned by the factor API, including partial, pending, failed, or mixed status.

The factor API excludes fully revoked records. A revoked-only historical pair therefore appears `absent`, which is the intended re-enrollment state after revocation/recovery is complete.

Legacy unbound factors do not satisfy Wallet MFA active state and remain manageable through the existing migration/revoke behavior.

The derivation lives in one small pure helper shared by Dashboard, Sidebar routing, and enrollment route guarding so the UI cannot apply three different definitions of “active”.

## Components and Data Flow

1. The application loads `factorApi.list()` for the authenticated user.
2. A pure helper derives `active | absent | attention` from `FactorInfo[]`.
3. Dashboard renders the Wallet MFA card and state-aware actions.
4. Sidebar and Dashboard actions navigate to `/wallet-mfa`.
5. A small `WalletMfaEntryRoute` resolves the authoritative factor state: active goes to the focused Dashboard card, absent goes to enrollment, and attention goes to Security.
6. `WalletEnrollmentRoute` uses the same derivation before rendering an authenticated enrollment wizard.
7. Setup-token enrollment bypasses authenticated factor-state routing and continues using the existing one-time setup context.

No factor state is persisted in localStorage. A refresh reloads the authoritative factor list from the API.

## Focus Behavior

The Dashboard card has a stable DOM anchor such as `wallet-mfa-status`. When the query parameter is `focus=wallet-mfa`, Dashboard scrolls the card into view, moves keyboard focus to it after factors finish loading, and applies a visible ring for about 2.5 seconds. The query parameter contains no sensitive state.

If factor loading fails, Dashboard shows an inline retry/error state and does not assume the pair is absent. This prevents an API outage from exposing a new-enrollment action.

## Error Handling

- Factor API failure in Dashboard or resolver: show error/retry; do not redirect to enrollment.
- Active pair with one stale/missing factor: derive `attention`, never `active`.
- Pending factor: route to Security, which continues polling while backend reconciliation checks receipts.
- Chain-failed or partial factor: route to Security and offer recovery/rebind; never send the user back to guarded enrollment.
- Direct active enrollment URL: redirect without invoking MetaMask or creating a challenge.
- Setup-token enrollment: preserve current timeout, account/network abort, and one-time-token behavior.

## Accessibility and Localization

- Status is expressed with text and icon, not color alone.
- The focused card is programmatically focusable and receives a visible focus/highlight state.
- New strings are added to both Vietnamese and English dictionaries.
- The sidebar item has a single unambiguous label and icon.

## Testing

### Pure state tests

- Two active wallet-bound factors derive `active`.
- One active factor, pending/failed pair, or mixed pair derives `attention`.
- No wallet-bound factors derives `absent`.
- Legacy unbound ZK factors do not derive `active`.

### Browser/component tests

- Sidebar renders one Wallet MFA item and no separate authenticated TOTP enrollment item.
- Active sidebar selection resolves through `/wallet-mfa`, reaches, and focuses the Dashboard card.
- Dashboard shows `Đã xác thực` only for the complete active pair.
- Active quick actions do not navigate to enrollment.
- Absent state navigates to enrollment.
- Attention state navigates to Security.
- Authenticated direct `/enroll/wallet-mfa` redirects for active and attention states.
- Setup-token enrollment still renders the wizard.
- Factor API failure does not redirect to enrollment.

### Regression verification

- Web lint and production build pass.
- Full browser suite passes.
- API behavior and wallet MFA proof ordering remain unchanged.

## Acceptance Criteria

- An already enrolled user cannot reach a blank/redundant enrollment wizard by selecting Wallet MFA from the authenticated navigation.
- The main Dashboard clearly shows Wallet MFA as successfully verified only when both required factors are active.
- The authenticated navigation no longer presents TOTP as an independent factor enrollment flow.
- Incomplete wallet MFA state leads to Security/recovery, not a duplicate enrollment.
- New-user and recovery setup-token enrollment continue to work unchanged.
