// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract AuthAuditTrail {
    struct AuthAnchor {
        bytes32 eventHash;
        bytes32 userCommitment;
        bytes32 factorCommitment;
        bytes32 requestCommitment;
        uint8 outcome;
        address reporter;
        uint64 timestamp;
    }

    uint256 public totalEvents;

    mapping(uint256 => AuthAnchor) private anchors;
    mapping(bytes32 => bool) public recordedEvents;

    event AuthenticationRecorded(
        uint256 indexed id,
        bytes32 indexed eventHash,
        bytes32 indexed userCommitment,
        bytes32 factorCommitment,
        bytes32 requestCommitment,
        uint8 outcome,
        address reporter,
        uint64 timestamp
    );

    error EmptyEventHash();
    error DuplicateEventHash(bytes32 eventHash);
    error InvalidOutcome(uint8 outcome);

    function recordAuthentication(
        bytes32 eventHash,
        bytes32 userCommitment,
        bytes32 factorCommitment,
        bytes32 requestCommitment,
        uint8 outcome
    ) external returns (uint256 id) {
        if (eventHash == bytes32(0)) {
            revert EmptyEventHash();
        }

        if (recordedEvents[eventHash]) {
            revert DuplicateEventHash(eventHash);
        }

        if (outcome > 1) {
            revert InvalidOutcome(outcome);
        }

        id = ++totalEvents;
        recordedEvents[eventHash] = true;
        anchors[id] = AuthAnchor({
            eventHash: eventHash,
            userCommitment: userCommitment,
            factorCommitment: factorCommitment,
            requestCommitment: requestCommitment,
            outcome: outcome,
            reporter: msg.sender,
            timestamp: uint64(block.timestamp)
        });

        emit AuthenticationRecorded(
            id,
            eventHash,
            userCommitment,
            factorCommitment,
            requestCommitment,
            outcome,
            msg.sender,
            uint64(block.timestamp)
        );
    }

    function getEvent(uint256 id) external view returns (AuthAnchor memory) {
        return anchors[id];
    }

    function verifyEventHash(bytes32 eventHash) external view returns (bool) {
        return recordedEvents[eventHash];
    }
}
