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
let retained = 0;

for (const asset of copies) {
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

if (copied === 0 && retained === 0) {
  console.warn("[zkp-assets] no assets copied");
}
