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
  build: {
    rollupOptions: {
      output: {
        /**
         * The Poseidon WASM blob and snarkjs are immutable third-party payloads
         * that dwarf everything else (~1.8 MB and ~450 KB). Bundled together
         * with our own proving code, editing one line of zkauth.ts invalidated
         * the whole 1.8 MB for every returning visitor. Splitting them out keeps
         * the vendor chunks cached across deploys.
         *
         * Both stay lazy: nothing in the eager graph imports them, so Rollup
         * still emits them as on-demand chunks behind the dynamic import.
         */
        manualChunks(id) {
          if (id.includes("poseidon_wasm") || id.includes("circomlibjs")) return "vendor-poseidon";
          if (id.includes("snarkjs")) return "vendor-snarkjs";
          return undefined;
        },
      },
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
