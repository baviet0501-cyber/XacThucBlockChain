import { prisma } from "../src/db/prisma.js";
import { config } from "../src/config.js";
import {
  createRecoveryCodeHash,
  createRecoveryCodes,
  createTotpSecret,
  encryptSecret,
  hashPassword
} from "../src/security.js";

const email = "demo@example.com";
const password = "DemoPass123!";

async function main() {
  const existing = await prisma.user.findUnique({ where: { email } });

  if (existing) {
    console.log(`Demo user already exists: ${email}`);
    return;
  }

  const totpSecret = createTotpSecret();
  const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);
  const recoveryCodes = createRecoveryCodes();

  await prisma.user.create({
    data: {
      email,
      displayName: "Demo User",
      roles: ["owner"],
      credentials: {
        create: {
          type: "password",
          passwordHash: await hashPassword(password)
        }
      },
      factors: {
        create: {
          type: "totp",
          status: "active",
          label: config.issuerName,
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
          confirmedAt: new Date()
        }
      },
      recoveryCodes: {
        create: recoveryCodes.map((code) => ({
          codeHash: createRecoveryCodeHash(code, config.appEncryptionKey)
        }))
      }
    }
  });

  console.log(`Demo user: ${email}`);
  console.log(`Demo password: ${password}`);
  console.log(`Demo TOTP secret: ${totpSecret}`);
  console.log(`Recovery codes: ${recoveryCodes.join(", ")}`);
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
