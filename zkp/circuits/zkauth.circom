// SPDX-License-Identifier: MIT
pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";

// zkAuth: prove a TOTP code/timestep leaf is in the enrolled Poseidon tree.
// Public inputs: root, timestep, nonce. Public output: Poseidon(root, timestep,
// nonce) — a binding over the public inputs, kept under the historical signal
// name `nullifier` so the compiled artifacts stay valid. It derives from
// nothing private, so it is NOT a nullifier in the usual sense; the API calls
// it `proofBinding`.
template ZkAuth(depth) {
    signal input root;
    signal input timestep;
    signal input nonce;
    signal input code;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal output nullifier;

    component leafHash = Poseidon(2);
    leafHash.inputs[0] <== code;
    leafHash.inputs[1] <== timestep;

    signal hashes[depth + 1];
    hashes[0] <== leafHash.out;

    signal left[depth];
    signal right[depth];
    component nodes[depth];
    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (pathIndices[i] - 1) === 0;

        left[i] <== hashes[i] + pathIndices[i] * (pathElements[i] - hashes[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (hashes[i] - pathElements[i]);
        nodes[i] = Poseidon(2);
        nodes[i].inputs[0] <== left[i];
        nodes[i].inputs[1] <== right[i];
        hashes[i + 1] <== nodes[i].out;
    }

    hashes[depth] === root;

    component nullifierHash = Poseidon(3);
    nullifierHash.inputs[0] <== root;
    nullifierHash.inputs[1] <== timestep;
    nullifierHash.inputs[2] <== nonce;
    nullifier <== nullifierHash.out;
}

component main { public [root, timestep, nonce] } = ZkAuth(8);
