// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title CommitmentRegistry
/// @notice Stores user commitments (UID hashes) for ZKPass passwordless authentication
/// @dev Each user registers a commitment = hash(UID, salt) during enrollment
contract CommitmentRegistry {
    // ─── Events ──────────────────────────────────────
    event CommitmentRegistered(bytes32 indexed commitment, address indexed user, bytes32 uidHash, uint256 timestamp);
    event CommitmentRevoked(
        bytes32 indexed commitment,
        address indexed registeredUser,
        address indexed revokedBy,
        uint256 timestamp
    );
    event VerifierUpdated(address indexed newVerifier);

    // ─── State ───────────────────────────────────────
    address public owner;
    address public verifier;  // Groth16 verifier contract address

    struct Registration {
        bytes32 commitment;
        bytes32 uidHash;       // Hash of the UID
        address user;          // Who registered
        bool active;
        uint256 timestamp;
    }

    struct CommitmentKey {
        address user;
        bytes32 commitment;
    }

    mapping(address => mapping(bytes32 => Registration)) public registrations;
    CommitmentKey[] public commitmentList;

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
    function register(bytes32 commitment, bytes32 uidHash) external {
        require(commitment != bytes32(0), "CommitmentRegistry: invalid commitment");
        Registration storage registration = registrations[msg.sender][commitment];
        require(!registration.active, "CommitmentRegistry: already registered");

        if (registration.user == address(0)) {
            registration.commitment = commitment;
            registration.uidHash = uidHash;
            registration.user = msg.sender;
            commitmentList.push(CommitmentKey({ user: msg.sender, commitment: commitment }));
        } else {
            require(registration.uidHash == uidHash, "CommitmentRegistry: uid hash mismatch");
        }

        registration.active = true;
        registration.timestamp = block.timestamp;
        emit CommitmentRegistered(commitment, msg.sender, registration.uidHash, block.timestamp);
    }

    /// @notice Verify a commitment exists and is active
    /// @param user The wallet that registered the commitment
    /// @param commitment The commitment to verify
    /// @return active Whether the commitment is active
    function verify(address user, bytes32 commitment) external view returns (bool active) {
        return registrations[user][commitment].active;
    }

    /// @notice Revoke a commitment (e.g., when user revokes the factor)
    /// @param user The wallet whose registration is being revoked
    /// @param commitment The commitment to revoke
    function revoke(address user, bytes32 commitment) external {
        require(msg.sender == user || msg.sender == owner, "CommitmentRegistry: not authorized");
        Registration storage registration = registrations[user][commitment];
        require(registration.active, "CommitmentRegistry: not active");

        registration.active = false;
        emit CommitmentRevoked(commitment, registration.user, msg.sender, block.timestamp);
    }

    /// @notice Get registration details for a wallet-scoped commitment
    function getRegistration(address registeredUser, bytes32 commitment) external view returns (
        address user,
        bytes32 uidHash,
        bool active,
        uint256 timestamp
    ) {
        Registration memory r = registrations[registeredUser][commitment];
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
