export const BN254_FIELD_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export type RandomBytesSource = (bytes: Uint8Array) => Uint8Array;

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

function browserRandomBytes(bytes: Uint8Array): Uint8Array {
  return crypto.getRandomValues(bytes);
}

export function generateZkSecret(randomBytes: RandomBytesSource = browserRandomBytes): string {
  for (;;) {
    const sample = bytesToBigInt(randomBytes(new Uint8Array(32)));
    if (sample > 0n && sample < BN254_FIELD_MODULUS) return sample.toString(10);
  }
}
