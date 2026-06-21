#!/bin/bash
set -euo pipefail

echo "🔧 Compiling passwordless.circom..."
circom zkp/circuits/passwordless.circom \
    --r1cs --wasm --sym \
    -o zkp/build \
    --O2

echo "✅ Compiled!"
echo "   Output: zkp/build/passwordless.r1cs"
echo "   Output: zkp/build/passwordless_js/passwordless.wasm"
