// SPDX-License-Identifier: MIT
pragma circom 2.1.6;

/*
 * ZKPass Passwordless Authentication Circuit
 * 
 * Proves knowledge of a privateKey derived from a UID without revealing it.
 *
 * Public inputs:  uid, nonce
 * Private inputs: privateKey
 * Public outputs: commitment, authHash
 *
 * Constraints:
 *   1. Poseidon(privateKey, uid) === commitment
 *      (proves the privateKey matches the registered commitment)
 *   2. Poseidon(privateKey, nonce) === authHash
 *      (proves the prover knows privateKey for this specific nonce/session)
 */

include "../node_modules/circomlib/circuits/poseidon.circom";

template Passwordless() {
    // ─── Public Inputs ──────────────────────────────
    signal input uid;
    signal input nonce;

    // ─── Private Inputs ─────────────────────────────
    signal input privateKey;

    // ─── Public Outputs ─────────────────────────────
    signal output commitment;
    signal output authHash;

    // ─── Constraint 1: Prove key ownership ──────────
    // commitment = Poseidon(privateKey, uid)
    component hash1 = Poseidon(2);
    hash1.inputs[0] <== privateKey;
    hash1.inputs[1] <== uid;
    commitment <== hash1.out;

    // ─── Constraint 2: Prove session freshness ──────
    // authHash = Poseidon(privateKey, nonce)
    component hash2 = Poseidon(2);
    hash2.inputs[0] <== privateKey;
    hash2.inputs[1] <== nonce;
    authHash <== hash2.out;
}

component main { public [uid, nonce] } = Passwordless();
