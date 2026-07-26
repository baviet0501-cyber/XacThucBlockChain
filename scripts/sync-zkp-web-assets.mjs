import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const webZkpDir = path.join(root, "apps/web/public/zkp");

// A circuit's proving artifacts are only usable as a PAIR: a freshly built
// .wasm combined with a stale tracked .zkey (or vice versa) produces proofs
// the verification key rejects, with no error until login time. A fully
// missing build/ is fine (tracked copies are retained); half a build is not.
const circuits = [
  {
    name: "passwordless",
    assets: [
      {
        from: path.join(root, "zkp/build/passwordless_js/passwordless.wasm"),
        to: path.join(webZkpDir, "passwordless.wasm"),
      },
      {
        from: path.join(root, "zkp/build/passwordless_final.zkey"),
        to: path.join(webZkpDir, "passwordless_final.zkey"),
      },
    ],
  },
  {
    name: "zkauth",
    assets: [
      {
        from: path.join(root, "zkp/build/zkauth_js/zkauth.wasm"),
        to: path.join(webZkpDir, "zkauth.wasm"),
      },
      {
        from: path.join(root, "zkp/build/zkauth_final.zkey"),
        to: path.join(webZkpDir, "zkauth_final.zkey"),
      },
    ],
  },
];

for (const circuit of circuits) {
  const present = circuit.assets.filter((asset) => fs.existsSync(asset.from));
  if (present.length > 0 && present.length < circuit.assets.length) {
    const missing = circuit.assets
      .filter((asset) => !fs.existsSync(asset.from))
      .map((asset) => path.relative(root, asset.from));
    console.error(
      `[zkp-assets] circuit "${circuit.name}" has a partial build: missing ${missing.join(", ")}. ` +
        "Rebuild the circuit (or clean zkp/build/) before running the web app — " +
        "mixing a fresh artifact with a stale one produces unverifiable proofs."
    );
    process.exit(1);
  }
}

let copied = 0;
let retained = 0;

for (const circuit of circuits) {
  for (const asset of circuit.assets) {
    if (!fs.existsSync(asset.from)) {
      if (fs.existsSync(asset.to) && fs.statSync(asset.to).size > 0) {
        retained += 1;
        console.log(`[zkp-assets] retained tracked ${path.relative(root, asset.to)}`);
      } else {
        console.warn(`[zkp-assets] unavailable ${path.relative(root, asset.to)} (source missing)`);
      }
      continue;
    }
    fs.mkdirSync(path.dirname(asset.to), { recursive: true });
    fs.copyFileSync(asset.from, asset.to);
    copied += 1;
    console.log(`[zkp-assets] copied ${path.relative(root, asset.to)}`);
  }
}

if (copied === 0 && retained === 0) {
  console.warn("[zkp-assets] no assets copied");
}
