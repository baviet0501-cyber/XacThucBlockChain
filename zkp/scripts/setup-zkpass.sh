#!/bin/bash
set -euo pipefail

echo "🚀 ZKPass Trusted Setup"
echo "========================"

CIRCUITS_DIR="zkp/circuits"
BUILD_DIR="zkp/build"
PTAU_FILE="$BUILD_DIR/pot14_final.ptau"
CIRCUIT="$CIRCUITS_DIR/passwordless.circom"
R1CS="$BUILD_DIR/passwordless.r1cs"
ZKEY_INIT="$BUILD_DIR/passwordless_0000.zkey"
ZKEY_FINAL="$BUILD_DIR/passwordless_final.zkey"
VKEY="$BUILD_DIR/verification_key.json"
WASM="$BUILD_DIR/passwordless_js/passwordless.wasm"

mkdir -p "$BUILD_DIR"

# Phase 1: Powers of Tau (only if not exists)
if [ ! -f "$PTAU_FILE" ]; then
    echo ""
    echo "📡 Phase 1: Powers of Tau (pot14)"
    echo "----------------------------------"
    npx snarkjs powersoftau new bn128 14 "$PTAU_FILE" 2>&1
    npx snarkjs powersoftau contribute "$PTAU_FILE" "$PTAU_FILE" --name="First contribution" -e="$(date)" 2>&1
    npx snarkjs powersoftau prepare phase2 "$PTAU_FILE" "$PTAU_FILE" 2>&1
else
    echo "✅ pot14_final.ptau already exists"
fi

# Compile circuit
echo ""
echo "🔧 Compiling circuit..."
echo "------------------------"
circom "$CIRCUIT" --r1cs --wasm --sym -o "$BUILD_DIR" --O2

echo "✅ Circuit compiled: passwordless.r1cs, passwordless.wasm"

# Phase 2: Circuit-specific setup
echo ""
echo "🔑 Phase 2: Proving key generation"
echo "------------------------------------"
npx snarkjs groth16 setup "$R1CS" "$PTAU_FILE" "$ZKEY_INIT" 2>&1
npx snarkjs zkey contribute "$ZKEY_INIT" "$ZKEY_FINAL" --name="Contributor" -e="$(date +%s)" 2>&1

# Export verification key
echo ""
echo "📋 Exporting verification key..."
echo "---------------------------------"
npx snarkjs zkey export verificationkey "$ZKEY_FINAL" "$VKEY"

echo ""
echo "✅ ZKPass Setup Complete!"
echo "   Circuit:    passwordless.circom"
echo "   Proving key: passwordless_final.zkey"
echo "   Verify key:  verification_key.json"
echo "   WASM:        passwordless.wasm"
echo ""
echo "📊 Circuit stats:"
npx snarkjs r1cs info "$R1CS"
