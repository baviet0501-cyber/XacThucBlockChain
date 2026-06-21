import { HardhatUserConfig } from "hardhat/config";
import "@matterlabs/hardhat-zksync-deploy";
import "@matterlabs/hardhat-zksync-solc";
import "@matterlabs/hardhat-zksync-verify";
import "@matterlabs/hardhat-zksync-ethers";
import * as dotenv from "dotenv";

dotenv.config();

const config: HardhatUserConfig = {
  zksolc: {
    version: "1.5.16",
    compilerSource: "binary",
    settings: {
      optimizer: { enabled: true, runs: 200 },
    },
  },
  defaultNetwork: "hardhat",
  solidity: {
    version: "0.8.28",
    settings: {
      optimizer: { enabled: true, runs: 200 },
    },
  },
  networks: {
    hardhat: {
      zksync: false,
    },
    localhost: {
      url: "http://127.0.0.1:8545",
    },
    // zkSync Era Sepolia testnet (chainId 300). Get free test ETH from a faucet.
    zkSyncTestnet: {
      url: process.env.ZKSYNC_TESTNET_URL || "https://sepolia.era.zksync.dev",
      ethNetwork: process.env.ETHEREUM_L1_URL || "sepolia",
      zksync: true,
      verifyURL: "https://explorer.sepolia.era.zksync.io/contract_verification",
    },
  },
};

export default config;
