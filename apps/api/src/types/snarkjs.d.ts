declare module "snarkjs" {
  namespace groth16 {
    function fullProve(
      input: Record<string, string | number | bigint>,
      wasmFile: string,
      zkeyFile: string
    ): Promise<{
      proof: {
        pi_a: [string, string, string];
        pi_b: [[string, string], [string, string], [string, string]];
        pi_c: [string, string, string];
        protocol: string;
        curve: string;
      };
      publicSignals: string[];
    }>;

    function verify(
      vk: unknown,
      publicSignals: string[],
      proof: {
        pi_a: [string, string];
        pi_b: [[string, string], [string, string]];
        pi_c: [string, string];
      }
    ): Promise<boolean>;

    function prove(
      zkeyData: Uint8Array,
      witness: Uint8Array
    ): Promise<{
      proof: unknown;
      publicSignals: string[];
    }>;
  }

  namespace powersOfTau {
    function newAccord(
      curve: string,
      power: number,
      fileName: string,
      logger?: unknown
    ): Promise<void>;

    function contribute(
      oldAccord: string,
      newAccord: string,
      name: string,
      entropy?: string,
      logger?: unknown
    ): Promise<void>;

    function beacon(
      oldAccord: string,
      newAccord: string,
      name: string,
      numIterations: number,
      logger?: unknown
    ): Promise<void>;

    function exportJson(
      ptauFile: string,
      logger?: unknown
    ): Promise<unknown>;
  }

  namespace zKey {
    function newZKey(
      r1csFile: string,
      ptauFile: string,
      zkeyFile: string,
      logger?: unknown
    ): Promise<void>;

    function contribute(
      zkeyFile: string,
      newZkeyFile: string,
      name: string,
      entropy?: string,
      logger?: unknown
    ): Promise<void>;

    function beacon(
      zkeyFile: string,
      newZkeyFile: string,
      name: string,
      numIterations: number,
      logger?: unknown
    ): Promise<void>;

    function exportVerificationKey(
      zkeyFile: string,
      logger?: unknown
    ): Promise<unknown>;
  }

  namespace wtns {
    function calculate(
      input: Record<string, string | number | bigint>,
      wasmFile: string,
      wtnsFile: string,
      logger?: unknown
    ): Promise<void>;
  }
}
