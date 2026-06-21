import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

try {
  const user = await prisma.user.findUnique({
    where: { email: "vietlun333@gmail.com" }
  });

  if (!user) {
    console.log("User vietlun333@gmail.com not found in database");
    process.exit(0);
  }

  console.log("Found user:", { id: user.id, email: user.email, displayName: user.displayName });

  await prisma.user.delete({ where: { id: user.id } });
  console.log("Successfully deleted user vietlun333@gmail.com");
} catch (err) {
  console.error("Error:", err);
  process.exit(1);
} finally {
  await prisma.$disconnect();
}
