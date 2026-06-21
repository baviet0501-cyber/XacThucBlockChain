import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
import { encryptSecretDeterministic } from "../src/security.js";
import { config } from "../src/config.js";

const prisma = new PrismaClient();

// Deterministic TOTP secret for demo accounts.
// In Google Authenticator: add account "Blockchain MFA Demo" with this secret
// to get valid 6-digit codes for login.
const DEMO_TOTP_SECRET = "JBSWY3DPEHPK3PXP";

const userDefs = [
  {
    email: "demo@example.com",
    displayName: "Demo User",
    roles: ["owner"] as const,
  },
  {
    email: "admin@example.com",
    displayName: "Admin User",
    roles: ["admin"] as const,
  },
  {
    email: "alice@example.com",
    displayName: "Alice Nguyen",
    roles: ["member"] as const,
  },
  {
    email: "bob@example.com",
    displayName: "Bob Tran",
    roles: ["member"] as const,
  },
  {
    email: "charlie@example.com",
    displayName: "Charlie Le",
    roles: ["viewer"] as const,
  },
];

async function main() {
  console.log("🌱 Seeding database...");

  const password = "DemoPass123!";
  const passwordHash = await bcrypt.hash(password, 12);

  // Encrypt the demo TOTP secret deterministically so it's always the same
  const encrypted = encryptSecretDeterministic(
    DEMO_TOTP_SECRET,
    config.appEncryptionKey,
  );

  for (const def of userDefs) {
    const existing = await prisma.user.findUnique({
      where: { email: def.email },
      include: { factors: true },
    });

    if (existing) {
      // Update existing user: reset password, ensure TOTP factor is correct
      await prisma.user.update({
        where: { email: def.email },
        data: {
          displayName: def.displayName,
          roles: def.roles as any,
        },
      });

      // Reset credential
      await prisma.credential.deleteMany({ where: { userId: existing.id } });
      await prisma.credential.create({
        data: { userId: existing.id, type: "password", passwordHash },
      });

      // Remove old broken factors and create a fresh one
      await prisma.factor.deleteMany({
        where: { userId: existing.id },
      });

      await prisma.factor.create({
        data: {
          userId: existing.id,
          type: "totp",
          status: "active",
          label: config.issuerName,
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
          confirmedAt: new Date(),
        },
      });

      console.log(`  ✏️  Updated ${def.email}`);
      continue;
    }

    // Create new user with TOTP factor
    const user = await prisma.user.create({
      data: {
        email: def.email,
        displayName: def.displayName,
        roles: def.roles as any,
        credentials: {
          create: { type: "password", passwordHash },
        },
        factors: {
          create: {
            type: "totp",
            status: "active",
            label: config.issuerName,
            secretCiphertext: encrypted.ciphertext,
            secretIv: encrypted.iv,
            secretTag: encrypted.tag,
            confirmedAt: new Date(),
          },
        },
      },
    });

    console.log(`  ✅ Created ${def.email} (${user.id})`);
  }

  console.log("✅ Seed complete!");
  console.log(
    `\n🔐 Demo TOTP Secret: ${DEMO_TOTP_SECRET}`,
  );
  console.log(
    "   Add this to Google Authenticator as time-based (TOTP) to log in.",
  );
}

main()
  .catch((e) => {
    console.error("❌ Seed failed:", e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
