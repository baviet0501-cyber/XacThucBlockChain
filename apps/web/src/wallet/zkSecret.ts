export const BN254_FIELD_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const SAMPLE_SPACE = 1n << 256n;
const ACCEPTANCE_BOUND = SAMPLE_SPACE - (SAMPLE_SPACE % BN254_FIELD_MODULUS);

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

export function generateZkSecret(): string {
  for (;;) {
    const sample = bytesToBigInt(crypto.getRandomValues(new Uint8Array(32)));
    if (sample >= ACCEPTANCE_BOUND) continue;
    const secret = sample % BN254_FIELD_MODULUS;
    if (secret !== 0n) return secret.toString(10);
  }
}
