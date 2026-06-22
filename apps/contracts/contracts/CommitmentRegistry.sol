// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title CommitmentRegistry
/// @notice Stores user commitments (UID hashes) for ZKPass passwordless authentication
/// @dev Each user registers a commitment = hash(UID, salt) during enrollment
contract CommitmentRegistry {
    // ─── Events ──────────────────────────────────────
    event CommitmentRegistered(bytes32 indexed commitment, address indexed user, string uidHash, uint256 timestamp);
    event CommitmentRevoked(bytes32 indexed commitment, address indexed user, uint256 timestamp);
    event VerifierUpdated(address indexed newVerifier);

    // ─── State ───────────────────────────────────────
    address public owner;
    address public verifier;  // Groth16 verifier contract address

    struct Registration {
        bytes32 commitment;
        string uidHash;        // Hash of the UID
        address user;          // Who registered
        bool active;
        uint256 timestamp;
    }

    mapping(bytes32 => Registration) public registrations;
    bytes32[] public commitmentList;

    // ─── Modifiers ───────────────────────────────────
    modifier onlyOwner() {
        require(msg.sender == owner, "CommitmentRegistry: not owner");
        _;
    }

    modifier onlyVerifier() {
        require(msg.sender == verifier, "CommitmentRegistry: not verifier");
        _;
    }

    // ─── Constructor ─────────────────────────────────
    constructor() {
        owner = msg.sender;
    }

    // ─── Core Functions ──────────────────────────────

    /// @notice Register a new commitment (called during enrollment)
    /// @param commitment Hash(UID, salt) or similar commitment
    /// @param uidHash Hash of the user identifier for lookup
    function register(bytes32 commitment, string calldata uidHash) external onlyOwner {
        require(commitment != bytes32(0), "CommitmentRegistry: invalid commitment");
        require(!registrations[commitment].active, "CommitmentRegistry: already registered");

        registrations[commitment] = Registration({
            commitment: commitment,
            uidHash: uidHash,
            user: msg.sender,
            active: true,
            timestamp: block.timestamp
        });

        commitmentList.push(commitment);
        emit CommitmentRegistered(commitment, msg.sender, uidHash, block.timestamp);
    }

    /// @notice Verify a commitment exists and is active
    /// @param commitment The commitment to verify
    /// @return active Whether the commitment is active
    function verify(bytes32 commitment) external view returns (bool active) {
        return registrations[commitment].active;
    }

    /// @notice Revoke a commitment (e.g., when user revokes the factor)
    /// @param commitment The commitment to revoke
    function revoke(bytes32 commitment) external {
        require(
            registrations[commitment].user == msg.sender || msg.sender == owner,
            "CommitmentRegistry: not authorized"
        );
        require(registrations[commitment].active, "CommitmentRegistry: not active");

        registrations[commitment].active = false;
        emit CommitmentRevoked(commitment, msg.sender, block.timestamp);
    }

    /// @notice Get registration details for a commitment
    function getRegistration(bytes32 commitment) external view returns (
        address user,
        string memory uidHash,
        bool active,
        uint256 timestamp
    ) {
        Registration memory r = registrations[commitment];
        return (r.user, r.uidHash, r.active, r.timestamp);
    }

    /// @notice Get total number of registered commitments
    function getCommitmentCount() external view returns (uint256) {
        return commitmentList.length;
    }

    // ─── Admin Functions ─────────────────────────────

    /// @notice Set the verifier contract address
    function setVerifier(address _verifier) external onlyOwner {
        require(_verifier != address(0), "CommitmentRegistry: invalid verifier");
        verifier = _verifier;
        emit VerifierUpdated(_verifier);
    }
}
