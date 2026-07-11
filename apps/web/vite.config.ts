import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const nodeRequire = createRequire(import.meta.url);
const poseidonEntry = resolve(
  dirname(nodeRequire.resolve("circomlibjs")),
  "../src/poseidon_wasm.js"
);
const workspaceShared = resolve(dirname(fileURLToPath(import.meta.url)), "../../packages/shared/src/index.ts");

export default defineConfig({
  plugins: [react(), tailwindcss()],
  optimizeDeps: {
    include: ["tweetnacl"],
  },
  resolve: {
    alias: {
      "@zkauth/poseidon": poseidonEntry,
      "@blockchain-mfa/shared": workspaceShared,
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/v1": {
        target: "http://localhost:4000",
        changeOrigin: true,
      },
      "/api": {
        target: "http://localhost:4000",
        changeOrigin: true,
      },
    },
  },
});
