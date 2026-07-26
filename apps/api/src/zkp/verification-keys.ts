import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/**
 * One resolver for every Groth16 verification key. Freshly generated artifacts
 * in zkp/build/ win over the tracked copies in zkp/ at every base directory —
 * previously the two verifiers disagreed on that order, so after a setup
 * re-run one of them could silently keep validating against the old key. The
 * load is logged with the file's hash so a divergence between the copies is
 * visible in the startup output.
 *
 * Misses are not cached here and must not throw: the ZKPass enroll gate polls
 * hasVerificationKey() and its dev-stub fallback branches on null.
 */
const CANDIDATE_BASES = [
  path.join(process.cwd(), "zkp/build"),
  path.join(process.cwd(), "zkp"),
  path.join(process.cwd(), "../../zkp/build"),
  path.join(process.cwd(), "../../zkp"),
];

export function loadVerificationKey(fileName: string): unknown | null {
  for (const base of CANDIDATE_BASES) {
    const candidate = path.join(base, fileName);
    if (!fs.existsSync(candidate)) continue;
    const raw = fs.readFileSync(candidate, "utf8");
    const digest = createHash("sha256").update(raw).digest("hex");
    console.log(`[zkp] ${fileName} loaded from ${candidate} (sha256:${digest.slice(0, 16)})`);
    return JSON.parse(raw);
  }
  return null;
}
