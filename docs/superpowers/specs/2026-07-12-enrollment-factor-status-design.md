# Enrollment Factor Status Design

## Problem

`EnrollZkPassPage` and `EnrollZkAuthPage` only remember successful enrollment in local React state. After a refresh or a later direct visit, that state is lost and the pages show enrollment controls even when the corresponding factor already exists.

The enrollment routes must load the server-owned factor state before deciding whether enrollment is available.

## Goals

- Show the current status of the matching ZKPass or zkAuth factor on its enrollment page.
- Hide enrollment controls when starting another enrollment would be invalid or unsafe.
- Provide a status-specific action when the user can retry, reload, or manage the factor.
- Preserve the current MetaMask encryption, on-chain registration, proof, and confirmation flows.
- Fail closed when factor status cannot be loaded.

## Non-Goals

- No API, Prisma, contract, ABI, or migration changes.
- No wallet recovery or wallet rebind behavior.
- No global factor state provider or broad routing refactor.
- No redesign of the Security page.
- No broad i18n conversion of enrollment-page text.

## Architecture

Each enrollment page receives a `listFactors` service, defaulting to `factorApi.list`. On mount, the page loads the factor list and selects the factor matching its protocol:

- ZKPass: `zk_passwordless`
- zkAuth: `zk_totp`

The page tracks one of four view states:

1. `loading`: factor state has not been resolved.
2. `load_error`: factor state could not be loaded.
3. `status`: a matching non-revoked factor exists.
4. `enrollment`: no matching factor exists, or the user explicitly restarts a retryable enrollment.

A small shared status component renders the icon, title, description, and optional action. Protocol-specific pages continue to own their existing enrollment logic.

## Status Mapping

| Factor status | Enrollment-page behavior | Action |
| --- | --- | --- |
| `active` | Show that the protocol is active and hide enrollment controls. | None required. |
| `pending` | Show that factor confirmation is incomplete. | Allow the user to restart enrollment with fresh client artifacts. |
| `pending_chain_confirm` | Show that blockchain confirmation is still pending and prevent duplicate enrollment. | Reload factor status. |
| `pending_revoke` | Show that revocation is in progress and prevent enrollment. | Navigate to `/security`. |
| `chain_failed` | Show that the previous blockchain enrollment failed. | Allow the user to restart enrollment. |
| `upgrade_required` | Explain that the legacy factor must be revoked before replacement. | Navigate to `/security`. |
| No matching factor | Show the existing enrollment flow. | Start enrollment. |

The API factor list excludes revoked factors, so a revoked factor is equivalent to no matching factor for enrollment-page rendering.

## Data Flow

1. The enrollment route mounts.
2. The page calls `listFactors()`.
3. While the request is pending, the page shows a loading skeleton and does not render enrollment controls.
4. The page selects the matching factor type.
5. If no factor exists, the existing enrollment UI is shown.
6. If a factor exists, the shared status component renders its mapped state and action.
7. A reload action calls `listFactors()` again.
8. A restart action clears the displayed factor status for the current page session and exposes the existing enrollment flow.
9. After successful enrollment or confirmation, the page immediately displays `active` and refreshes factor state from the API.

## Error Handling

- A failed `/factors` request renders a load error and a retry button.
- Enrollment controls remain hidden while status is unknown, preventing accidental duplicate enrollment.
- A failed retry leaves the error state visible.
- Existing enrollment errors continue to be displayed by the protocol-specific page.
- Navigation actions use the existing `/security` route and do not mutate factor state.

## Components And Interfaces

### Enrollment service interfaces

Both `EnrollZkPassServices` and `EnrollZkAuthServices` gain:

```ts
listFactors(): Promise<{ factors: FactorInfo[]; mfaRequired: boolean }>;
```

The production implementation delegates to `factorApi.list`. Browser harnesses provide deterministic factor states.

### Shared status UI

The shared component accepts the protocol label, `FactorStatus`, and callbacks for reload, restart, and Security navigation. It contains presentation and status mapping only; it does not call APIs or own enrollment state.

## Testing

Browser coverage will verify:

- Active ZKPass and active zkAuth pages show their active state and hide enrollment buttons.
- `pending`, `pending_chain_confirm`, `pending_revoke`, `chain_failed`, and `upgrade_required` render the expected status and action.
- Restart is available only for `pending` and `chain_failed`.
- Reload requests factor state again.
- Security actions navigate to `/security`.
- Factor-list failures never expose enrollment controls and can be retried.
- Existing ZKPass and zkAuth enrollment sequences remain unchanged.

Final verification commands:

```bash
npm run lint
npm run test
npm run test:browser
npm run build
```
