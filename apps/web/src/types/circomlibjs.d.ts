declare module "@zkauth/poseidon" {
  export function buildPoseidon(): Promise<{
    (inputs: Array<string | number | bigint>): unknown;
    F: { toObject(value: unknown): bigint };
  }>;
}
