// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title AuthAuditTrail
/// @notice Stores cryptographic commitments of authentication events on-chain
/// @dev Each event is a hash of (eventType, userId, outcome, requestId, timestamp)
contract AuthAuditTrail {
    // ─── Events ──────────────────────────────────────
    event EventAnchored(bytes32 indexed eventHash, uint256 indexed blockNumber, address indexed anchorer, uint256 timestamp);
    event ContractPaused(address indexed by);
    event ContractUnpaused(address indexed by);

    // ─── State ───────────────────────────────────────
    address public owner;
    bool public paused;

    struct Anchor {
        bytes32 eventHash;
        uint256 blockNumber;
        uint256 timestamp;
        address anchorer;
        bool exists;
    }

    // eventHash => Anchor details
    mapping(bytes32 => Anchor) public anchors;
    bytes32[] public eventHashes;

    uint256 public totalEvents;

    // ─── Modifiers ───────────────────────────────────
    modifier onlyOwner() {
        require(msg.sender == owner, "AuthAuditTrail: not owner");
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "AuthAuditTrail: paused");
        _;
    }

    // ─── Constructor ─────────────────────────────────
    constructor() {
        owner = msg.sender;
    }

    // ─── Core Functions ──────────────────────────────

    /// @notice Anchor a single event hash to the blockchain
    /// @param eventHash The SHA-256 hash of the authentication event
    function anchorEvent(bytes32 eventHash) external onlyOwner whenNotPaused {
        require(eventHash != bytes32(0), "AuthAuditTrail: invalid hash");
        require(!anchors[eventHash].exists, "AuthAuditTrail: already anchored");

        anchors[eventHash] = Anchor({
            eventHash: eventHash,
            blockNumber: block.number,
            timestamp: block.timestamp,
            anchorer: msg.sender,
            exists: true
        });

        eventHashes.push(eventHash);
        totalEvents++;

        emit EventAnchored(eventHash, block.number, msg.sender, block.timestamp);
    }

    /// @notice Batch anchor multiple event hashes
    /// @param _eventHashes Array of event hashes to anchor
    function batchAnchor(bytes32[] calldata _eventHashes) external onlyOwner whenNotPaused {
        for (uint256 i = 0; i < _eventHashes.length; i++) {
            if (_eventHashes[i] != bytes32(0) && !anchors[_eventHashes[i]].exists) {
                anchors[_eventHashes[i]] = Anchor({
                    eventHash: _eventHashes[i],
                    blockNumber: block.number,
                    timestamp: block.timestamp,
                    anchorer: msg.sender,
                    exists: true
                });
                eventHashes.push(_eventHashes[i]);
                totalEvents++;
                emit EventAnchored(_eventHashes[i], block.number, msg.sender, block.timestamp);
            }
        }
    }

    // ─── Query Functions ─────────────────────────────

    /// @notice Verify if an event hash has been anchored
    /// @param eventHash The hash to verify
    /// @return exists Whether the event is anchored
    /// @return blockNumber The block when it was anchored
    /// @return timestamp The timestamp when it was anchored
    function verifyEvent(bytes32 eventHash) external view returns (
        bool exists,
        uint256 blockNumber,
        uint256 timestamp,
        address anchorer
    ) {
        Anchor memory a = anchors[eventHash];
        return (a.exists, a.blockNumber, a.timestamp, a.anchorer);
    }

    /// @notice Get total number of anchored events
    function getEventCount() external view returns (uint256) {
        return totalEvents;
    }

    /// @notice Get event hash at index
    function getEventHash(uint256 index) external view returns (bytes32) {
        require(index < eventHashes.length, "AuthAuditTrail: index out of bounds");
        return eventHashes[index];
    }

    /// @notice Get multiple event hashes with pagination
    function getEventHashes(uint256 offset, uint256 limit) external view returns (bytes32[] memory) {
        uint256 end = offset + limit;
        if (end > eventHashes.length) end = eventHashes.length;
        uint256 count = end - offset;

        bytes32[] memory result = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            result[i] = eventHashes[offset + i];
        }
        return result;
    }

    // ─── Admin Functions ─────────────────────────────

    /// @notice Pause the contract (emergency stop)
    function pause() external onlyOwner {
        paused = true;
        emit ContractPaused(msg.sender);
    }

    /// @notice Unpause the contract
    function unpause() external onlyOwner {
        paused = false;
        emit ContractUnpaused(msg.sender);
    }

    /// @notice Transfer ownership
    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "AuthAuditTrail: invalid owner");
        owner = newOwner;
    }
}
