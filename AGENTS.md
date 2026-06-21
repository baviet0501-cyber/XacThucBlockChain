# Repository Guidelines

## Project Structure & Module Organization

This is a TypeScript npm workspace for a blockchain MFA project. Main code lives in `apps/`; shared contracts live in `packages/`.

- `apps/api`: Express API, Prisma access, middleware, auth/MFA modules, ZKP helpers, and Vitest tests in `src/*.test.ts`.
- `apps/web`: Vite React frontend with pages, hooks, UI components, API client, styles, and browser ZKP helpers.
- `apps/contracts`: Hardhat contracts, deployment scripts, generated artifacts, and contract tests.
- `packages/shared`: shared TypeScript types, schemas, and errors.
- `scripts` and `zkp`: local utility scripts and zero-knowledge circuit tooling.

## Build, Test, and Development Commands

Run from the repository root unless noted.

- `npm install`: install workspace dependencies from `package-lock.json`.
- `npm run dev`: start API and web dev servers concurrently.
- `npm run dev:api` / `npm run dev:web`: run one app during focused work.
- `npm run build`: build shared package, API, and web app.
- `npm run lint`: run TypeScript checks with `tsc --noEmit`.
- `npm run test`: run API Vitest suites.
- `npm run test:contracts`: run Hardhat contract tests.
- `npm run db:generate`, `npm run db:migrate`, `npm run db:seed`: manage Prisma client, migrations, and seed data.

## Coding Style & Naming Conventions

Use ESM TypeScript throughout. Keep imports explicit and prefer workspace boundaries (`@blockchain-mfa/shared` for cross-app contracts). Follow local style: two-space indentation, semicolons, double quotes, `PascalCase` React components, `camelCase` functions/variables, and `*.test.ts` tests. Keep API validation close to handlers, or in `packages/shared` when reused.

## Testing Guidelines

API tests use Vitest and Supertest under `apps/api/src`. Contract tests use Hardhat under `apps/contracts/test`. Add focused tests for auth, MFA, audit, database, and ZKP changes. Before a PR, run `npm run lint`, `npm run test`, and `npm run build`; also run `npm run test:contracts` for Solidity or deployment changes.

## Commit & Pull Request Guidelines

Recent history uses Conventional Commits such as `feat(api): ...` and `feat(web): ...`. Use `type(scope): summary`, with scopes like `api`, `web`, `contracts`, `shared`, or `zkp`. PRs should include a description, linked issue when available, test results, migration notes, and screenshots for UI changes.

## Security & Configuration Tips

Do not commit real secrets, private keys, database URLs, JWT secrets, or wallet mnemonics. Keep runtime values in Git-ignored environment files and document placeholders only. Treat auth, roles, CORS, cookies, ZKP verification, Prisma migrations, and Hardhat network settings as security-sensitive; prefer small reviewed changes with tests. Note the zero-knowledge boundaries: ZKPass private keys are derived client-side (PBKDF2) from a user passphrase and stored only in the browser — never send them to the API, and never commit a passphrase. The dev-mode ZKPass stub only matches the registered commitment; it is not a full proof and requires the real Groth16 circuit + verification key for production-grade verification. zkAuth TOTP secrets are encrypted server-side (the server must decrypt to verify tokens), while the Merkle tree lives client-side.
