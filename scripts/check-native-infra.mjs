// Script to check native infrastructure before running tests
import { execSync } from "child_process";

const checks = [
  { name: "PostgreSQL", cmd: "psql --version", optional: false },
  { name: "Node.js", cmd: "node --version", optional: false },
  { name: "npm", cmd: "npm --version", optional: false },
];

let allPassed = true;

console.log("🔍 Checking infrastructure...\n");

for (const check of checks) {
  try {
    const output = execSync(check.cmd, { encoding: "utf8", timeout: 5000 });
    console.log(`  ✅ ${check.name}: ${output.trim()}`);
  } catch (err) {
    console.log(`  ❌ ${check.name}: Not found`);
    if (!check.optional) {
      allPassed = false;
    }
  }
}

console.log("");
if (allPassed) {
  console.log("✅ All infrastructure checks passed!\n");
} else {
  console.log("⚠️  Some checks failed. Install missing dependencies and try again.\n");
  process.exit(1);
}
