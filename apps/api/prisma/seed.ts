import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

/**
 * Seed entrypoint.
 *
 * The database intentionally ships empty — there are no pre-created accounts.
 * New users register themselves via the API/UI. This script is kept as a no-op
 * so `prisma migrate reset` (which runs `db:seed`) produces a clean, empty DB
 * instead of re-introducing demo accounts.
 */
async function main() {
  console.log("🌱 Seed: no demo accounts. Database is intentionally empty.");
  console.log("   Register new users via the UI or /v1/auth/register.");
}

main()
  .then(() => console.log("✅ Seed complete!"))
  .catch((e) => {
    console.error("❌ Seed failed:", e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
