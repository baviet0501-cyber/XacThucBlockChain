// Shared exec helper + snarkjs/circom resolvers cho các setup script.
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const require = createRequire(import.meta.url);
const IS_WIN = process.platform === "win32";
const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Đường dẫn tuyệt đối tới CLI entry của snarkjs.
 * snarkjs có "exports" map chỉ cho phép subpath ".", nên không resolve được
 * package.json hay build/cli.cjs trực tiếp. Giải pháp: resolve main entry
 * (được phép), lùi 1 cấp để lấy package dir, rồi ghép bin từ package.json.
 */
export function snarkBin() {
  const mainPath = require.resolve("snarkjs"); // node_modules/snarkjs/build/main.cjs
  const pkgDir = path.dirname(path.dirname(mainPath)); // node_modules/snarkjs
  const pkg = JSON.parse(readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  return path.join(pkgDir, pkg.bin.snarkjs);
}

/** Đường dẫn tuyệt đối tới binary circom 2.x (scripts/bin). */
export function circomBin() {
  // Lên từ zkp/scripts/lib/ → repo root → scripts/bin/circom(.exe)
  const repo = path.resolve(__dirname, "../../../");
  const exe = IS_WIN ? "circom.exe" : "circom";
  const candidate = path.join(repo, "scripts", "bin", exe);
  if (!existsSync(candidate)) {
    throw new Error(
      "circom binary không tìm thấy ở " + candidate + ".\n" +
        "Tải circom 2.x từ https://github.com/iden3/circom/releases/latest\n" +
        "  (Windows: circom-windows-amd64.exe → scripts/bin/circom.exe)\n" +
        "  (Linux/mac: circom-linux-amd64 / circom-darwin-amd64 → scripts/bin/circom)\n" +
        "Sau đó chạy lại: npm run zk:setup"
    );
  }
  return candidate;
}

/** Throw kèm hướng dẫn nếu circom binary không có. */
export function requireCircom() {
  circomBin(); // throw nếu thiếu
}

/**
 * Chạy lệnh, thừa kế stdio. Trên Windows cần shell=true để resolve circom.exe;
 * khi đó phải tự quote cmd/args vì cmd.exe không quote path có space
 * (vd "C:\Program Files\nodejs\node.exe").
 */
export function run(cmd, args, cwd, opts = {}) {
  console.log(`  $ ${cmd} ${args.join(" ")}`);
  if (IS_WIN) {
    const quote = (s) => /[ \t]/.test(s) ? `"${s}"` : s;
    const line = [quote(cmd), ...args.map(quote)].join(" ");
    execFileSync(line, [], { cwd, stdio: "inherit", shell: true, ...opts });
  } else {
    execFileSync(cmd, args, { cwd, stdio: "inherit", shell: false, ...opts });
  }
}
