# Password Reset Development OTP Terminal Design

## Goal

Prevent password-reset OTP values from reaching the browser while preserving a convenient development workflow through the API terminal running under `npm run dev`.

## Current Problem

In development, `POST /auth/password-reset/request` includes `devOtp` in its JSON response. The web page reads that field and renders `Development OTP: <code>`. This exposes the reset credential through both the page and browser network tools.

## Design

- The password-reset request endpoint always returns the same public response: `{ "status": "accepted" }`.
- When `config.isDev` is true and the requested account exists, the API writes the generated OTP to its own standard output. Because the root development command runs API and web concurrently, the message appears in the terminal running `npm run dev`.
- The development log identifies the account with a masked email address and includes the plaintext OTP, for example: `[password-reset] development OTP for ba***@example.com: 388252`.
- When the account does not exist, the API does not generate or log a usable OTP and keeps the same public response and timing-defense behavior.
- Production never logs the OTP and never returns it. Production delivery through email or SMS remains outside this change.
- Audit events, error responses, database records, and structured request logs must not contain the plaintext OTP.

## Web And Shared Contracts

- Remove `devOtp` from `PasswordResetRequestResponse`.
- Remove the frontend `devOtp` state and the development OTP banner.
- After a successful request, the page continues directly to the existing OTP and new-password form without revealing the code.
- Existing generic accepted/error behavior remains unchanged.

## Testing

- API development test captures `console.info` and verifies one masked-email OTP message for an existing account while the response contains no `devOtp` field.
- API test verifies no OTP log for an unknown account.
- API production-mode test verifies no OTP log and no OTP response field.
- Existing reset tests obtain the development OTP from the captured API log or a test-only helper rather than the HTTP response.
- Browser tests assert that the frontend never displays `Development OTP`, even if a test service attempts to return an extra field at runtime.
- Run `npm run lint`, `npm run test`, `npm run test:browser`, and `npm run build`.

## Security Boundaries

- Terminal logging is development-only and remains sensitive; developers must not publish or persist terminal output containing OTPs.
- The change removes browser disclosure but does not constitute production OTP delivery.
- OTP expiry, attempt limits, one-time consumption, session revocation, anti-enumeration responses, and password validation remain unchanged.
