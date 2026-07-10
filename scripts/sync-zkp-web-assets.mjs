import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const webZkpDir = path.join(root, "apps/web/public/zkp");
const copies = [
  {
    from: path.join(root, "zkp/build/passwordless_js/passwordless.wasm"),
    to: path.join(webZkpDir, "passwordless.wasm"),
  },
  {
    from: path.join(root, "zkp/build/passwordless_final.zkey"),
    to: path.join(webZkpDir, "passwordless_final.zkey"),
  },
  {
    from: path.join(root, "zkp/build/zkauth_js/zkauth.wasm"),
    to: path.join(webZkpDir, "zkauth.wasm"),
  },
  {
    from: path.join(root, "zkp/build/zkauth_final.zkey"),
    to: path.join(webZkpDir, "zkauth_final.zkey"),
  },
];

let copied = 0;

for (const asset of copies) {
  if (!fs.existsSync(asset.from)) {
    console.warn(`[zkp-assets] skip missing ${path.relative(root, asset.from)}`);
    continue;
  }
  fs.mkdirSync(path.dirname(asset.to), { recursive: true });
  fs.copyFileSync(asset.from, asset.to);
  copied += 1;
  console.log(`[zkp-assets] copied ${path.relative(root, asset.to)}`);
}

if (copied === 0) {
  console.warn("[zkp-assets] no assets copied");
}
