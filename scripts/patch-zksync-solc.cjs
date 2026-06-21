#!/usr/bin/env node
/**
 * Patches @matterlabs/hardhat-zksync-solc to work with undici 6.x.
 *
 * The plugin hardcodes `maxRedirections` in undici request options, but undici
 * 6.x removed that request-level option (it must be set on the dispatcher).
 * This script:
 *   1. Replaces the `download()` call with a version that falls back to manual
 *      redirect following if `maxRedirections` is rejected.
 *   2. Removes the `maxRedirections: 0` from `getLatestRelease` (which only
 *      needed "no redirects" — the default).
 *
 * Idempotent: re-running on an already-patched file is a no-op.
 *
 * Run automatically as a postinstall hook from the workspace root:
 *   "postinstall": "node scripts/patch-zksync-solc.js"
 */

"use strict";

const fs = require("fs");
const path = require("path");

const TARGETS = [
  // Workspaces hoist: the module lives at the workspace root.
  "node_modules/@matterlabs/hardhat-zksync-solc/dist/src/utils.js",
];

const MARKER = "// PATCHED-UNDICI-6 (manual redirect fallback)";
const OLD_DOWNLOAD_BLOCK = `    const response = await request(url, {
        dispatcher,
        headersTimeout: timeoutMillis,
        maxRedirections: 10,
        method: 'GET',
        headers: {
            ...extraHeaders,
            'User-Agent': \`\${userAgent}\`,
        },
    });`;

const NEW_DOWNLOAD_BLOCK = `    const response = await request(url, {
        dispatcher,
        headersTimeout: timeoutMillis,
        maxRedirections: 10,
        method: 'GET',
        headers: {
            ...extraHeaders,
            'User-Agent': \`\${userAgent}\`,
        },
    }).catch(async (e) => {
        if (e.message && e.message.includes('maxRedirections')) {
            ${MARKER}
            let curUrl = url;
            for (let i = 0; i < 10; i++) {
                const r = await request(curUrl, { dispatcher, headersTimeout: timeoutMillis, method: 'GET', headers: { ...extraHeaders, 'User-Agent': \`\${userAgent}\` } });
                if (r.statusCode >= 300 && r.statusCode < 400 && r.headers['location']) {
                    await r.body.text();
                    curUrl = new URL(r.headers['location'], curUrl).toString();
                    continue;
                }
                return r;
            }
            throw new Error('Too many redirects');
        }
        throw e;
    });`;

let changed = 0;
let skipped = 0;

for (const rel of TARGETS) {
  const abs = path.resolve(process.cwd(), rel);
  if (!fs.existsSync(abs)) {
    // Module not installed (e.g. workspace not used) — skip silently.
    continue;
  }
  let src = fs.readFileSync(abs, "utf8");

  if (src.includes(MARKER)) {
    skipped++;
    console.log(`[patch-zksync-solc] already patched: ${rel}`);
    continue;
  }

  let next = src;

  // 1) download(): wrap with manual-redirect fallback.
  if (next.includes(OLD_DOWNLOAD_BLOCK)) {
    next = next.replace(OLD_DOWNLOAD_BLOCK, NEW_DOWNLOAD_BLOCK);
  } else {
    console.warn(`[patch-zksync-solc] WARNING: download() block not found in ${rel} (plugin version may have changed)`);
  }

  // 2) getLatestRelease(): drop `maxRedirections: 0` (default is 0).
  next = next.replace(
    /(\bconst response = await request\(url, \{\s+headersTimeout: timeout,\s+)maxRedirections: 0,\s+/g,
    "$1"
  );

  if (next !== src) {
    fs.writeFileSync(abs, next);
    changed++;
    console.log(`[patch-zksync-solc] patched: ${rel}`);
  } else {
    skipped++;
    console.log(`[patch-zksync-solc] nothing to change in ${rel}`);
  }
}

console.log(
  `[patch-zksync-solc] done: ${changed} patched, ${skipped} skipped`
);
