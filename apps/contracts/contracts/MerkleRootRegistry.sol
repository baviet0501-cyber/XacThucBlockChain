// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title MerkleRootRegistry
/// @notice Stores Merkle tree roots for zkAuth ZK-TOTP verification
/// @dev Each user deploys a Merkle tree from TOTP hashes and stores the root here
contract MerkleRootRegistry {
    // ─── Events ──────────────────────────────────────
    event RootSet(bytes32 indexed root, address indexed user, uint256 timestamp, uint256 chainId);
    event RootRevoked(
        bytes32 indexed root,
        address indexed registeredUser,
        address indexed revokedBy,
        uint256 timestamp
    );
    event ProofVerified(
        address indexed registeredUser,
        bytes32 indexed root,
        bytes32 indexed leaf,
        bool result,
        uint256 timestamp
    );

    // ─── State ───────────────────────────────────────
    address public owner;

    struct RootEntry {
        bytes32 root;
        address user;
        bool active;
        uint256 timestamp;
        uint256 chainId;
        uint256 usedCount;
    }

    struct RootKey {
        address user;
        bytes32 root;
    }

    mapping(address => mapping(bytes32 => RootEntry)) public roots;
    RootKey[] public rootList;

    // ─── Modifiers ───────────────────────────────────
    modifier onlyOwner() {
        require(msg.sender == owner, "MerkleRootRegistry: not owner");
        _;
    }

    // ─── Constructor ─────────────────────────────────
    constructor() {
        owner = msg.sender;
    }

    // ─── Core Functions ──────────────────────────────

    /// @notice Register a new Merkle root
    /// @param root The Merkle tree root hash
    function setRoot(bytes32 root) external {
        require(root != bytes32(0), "MerkleRootRegistry: invalid root");
        RootEntry storage entry = roots[msg.sender][root];
        require(!entry.active, "MerkleRootRegistry: root already set");

        if (entry.user == address(0)) {
            entry.root = root;
            entry.user = msg.sender;
            entry.chainId = block.chainid;
            rootList.push(RootKey({ user: msg.sender, root: root }));
        }

        entry.active = true;
        entry.timestamp = block.timestamp;
        emit RootSet(root, msg.sender, block.timestamp, block.chainid);
    }

    /// @notice Verify a Merkle proof against a registered root
    /// @param user The wallet that registered the root
    /// @param proof The Merkle proof (concatenated sibling hashes)
    /// @param root The registered Merkle root
    /// @param leaf The leaf hash to verify
    /// @return isValid Whether the proof is valid
    function verify(
        address user,
        bytes32[] calldata proof,
        bytes32 root,
        bytes32 leaf
    ) external view returns (bool isValid) {
        RootEntry memory entry = roots[user][root];
        require(entry.active, "MerkleRootRegistry: root not found");

        bytes32 computedHash = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            if (computedHash < proof[i]) {
                computedHash = keccak256(abi.encodePacked(computedHash, proof[i]));
            } else {
                computedHash = keccak256(abi.encodePacked(proof[i], computedHash));
            }
        }

        return computedHash == root;
    }

    /// @notice Verify a Merkle proof with update (increments used count)
    function verifyAndConsume(
        address user,
        bytes32[] calldata proof,
        bytes32 root,
        bytes32 leaf
    ) external returns (bool isValid) {
        require(msg.sender == user || msg.sender == owner, "MerkleRootRegistry: not authorized");

        isValid = this.verify(user, proof, root, leaf);
        if (isValid) {
            roots[user][root].usedCount++;
        }

        emit ProofVerified(user, root, leaf, isValid, block.timestamp);
        return isValid;
    }

    /// @notice Revoke a wallet-scoped Merkle root
    function revokeRoot(address user, bytes32 root) external {
        require(msg.sender == user || msg.sender == owner, "MerkleRootRegistry: not authorized");
        RootEntry storage entry = roots[user][root];
        require(entry.active, "MerkleRootRegistry: not active");

        entry.active = false;
        emit RootRevoked(root, entry.user, msg.sender, block.timestamp);
    }

    /// @notice Get wallet-scoped root details
    function getRoot(address registeredUser, bytes32 root) external view returns (
        address user,
        bool active,
        uint256 timestamp,
        uint256 chainId,
        uint256 usedCount
    ) {
        RootEntry memory r = roots[registeredUser][root];
        return (r.user, r.active, r.timestamp, r.chainId, r.usedCount);
    }

    /// @notice Get total number of wallet-scoped root entries
    function getRootCount() external view returns (uint256) {
        return rootList.length;
    }
}
