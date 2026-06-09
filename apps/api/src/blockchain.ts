import { createPublicClient, createWalletClient, http, parseAbi, type Address, type Hash, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import type { ChainMode } from "./types.js";
import { bytes32Hash, randomToken } from "./security.js";

const auditAbi = parseAbi([
  "function recordAuthentication(bytes32 eventHash, bytes32 userCommitment, bytes32 factorCommitment, bytes32 requestCommitment, uint8 outcome) returns (uint256)"
]);

export type AnchorInput = {
  eventHash: string;
  userCommitment: string;
  factorCommitment: string;
  requestCommitment: string;
  outcomeCode: number;
};

export type AnchorResult = {
  chainMode: ChainMode;
  txHash: string;
  blockNumber?: number;
  error?: string;
};

export class BlockchainAuditService {
  private readonly account?: ReturnType<typeof privateKeyToAccount>;
  private readonly address?: Address;
  private readonly publicClient?: ReturnType<typeof createPublicClient>;
  private readonly walletClient?: ReturnType<typeof createWalletClient>;

  constructor(options: { rpcUrl?: string; privateKey?: string; contractAddress?: string }) {
    if (options.rpcUrl && options.privateKey && options.contractAddress) {
      const account = privateKeyToAccount(options.privateKey as Hex);
      const transport = http(options.rpcUrl);

      this.account = account;
      this.address = options.contractAddress as Address;
      this.publicClient = createPublicClient({ transport });
      this.walletClient = createWalletClient({ account, transport });
    }
  }

  async anchor(input: AnchorInput): Promise<AnchorResult> {
    if (!this.address || !this.publicClient || !this.walletClient || !this.account) {
      return {
        chainMode: "simulated",
        txHash: bytes32Hash(`${input.eventHash}:${Date.now()}:${randomToken(8)}`)
      };
    }

    try {
      const hash = await this.walletClient.writeContract({
        account: this.account,
        address: this.address,
        abi: auditAbi,
        chain: null,
        functionName: "recordAuthentication",
        args: [
          input.eventHash as Hash,
          input.userCommitment as Hash,
          input.factorCommitment as Hash,
          input.requestCommitment as Hash,
          input.outcomeCode
        ]
      });
      const receipt = await this.publicClient.waitForTransactionReceipt({ hash });

      return {
        chainMode: "evm",
        txHash: hash,
        blockNumber: Number(receipt.blockNumber)
      };
    } catch (error) {
      return {
        chainMode: "failed",
        txHash: bytes32Hash(`${input.eventHash}:failed:${Date.now()}`),
        error: error instanceof Error ? error.message : "Unknown blockchain error"
      };
    }
  }
}
