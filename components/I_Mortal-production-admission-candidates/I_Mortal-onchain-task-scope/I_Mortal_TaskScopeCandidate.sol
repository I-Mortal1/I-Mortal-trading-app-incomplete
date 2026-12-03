// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @title I_Mortal task scope candidate
/// @notice UNSELECTED public scope validation only. No signature, attestation,
/// threshold, policy approval, wallet enrollment, nonce consumption or execution.
/// This library cannot establish an authorized action or accept private material.
library I_Mortal_TaskScopeCandidate {
    bytes32 internal constant DOMAIN = keccak256("I_Mortal_TaskScopeCandidate:v1");
    uint8 internal constant MANUAL = 1;
    uint8 internal constant AGENT = 2;
    uint64 internal constant MAX_TASK_SECONDS = 60;

    struct TaskScope {
        uint256 chainId;
        address gateway;
        address wallet;
        uint8 lane;
        address sessionAgent;
        bytes32 sessionId;
        bytes32 taskId;
        bytes32 requestId;
        bytes32 policyDigest;
        uint64 policyEpoch;
        bytes32 attestedRuntimeDigest;
        bytes32 participantSetDigest;
        bytes32 taskPublicKeyDigest;
        uint256 nonce;
        uint64 issuedAt;
        uint64 expiresAt;
        bytes32 callHash;
    }
    error InvalidTaskScope();

    /// @dev Expected values must come from independently enrolled contract state,
    /// never a caller echo. actualCallHash must be keccak256 of exact wallet-call
    /// bytes. A returned public digest is correlation only, not approval/proof.
    function validateAndHash(
        TaskScope memory scope,
        bytes32 actualCallHash,
        uint256 expectedNonce,
        bytes32 activePolicyDigest,
        uint64 activePolicyEpoch
    ) internal view returns (bytes32) {
        if (scope.chainId != block.chainid || scope.gateway != address(this) ||
            scope.wallet == address(0) || scope.wallet == address(this) || scope.wallet.code.length == 0 ||
            scope.taskId == bytes32(0) || scope.requestId == bytes32(0) ||
            activePolicyDigest == bytes32(0) || activePolicyEpoch == 0 ||
            scope.policyDigest != activePolicyDigest || scope.policyEpoch != activePolicyEpoch ||
            scope.attestedRuntimeDigest == bytes32(0) || scope.participantSetDigest == bytes32(0) ||
            scope.taskPublicKeyDigest == bytes32(0) || scope.nonce != expectedNonce ||
            actualCallHash == bytes32(0) || scope.callHash != actualCallHash)
            revert InvalidTaskScope();
        if (scope.issuedAt > block.timestamp || scope.expiresAt <= block.timestamp ||
            scope.expiresAt <= scope.issuedAt || scope.expiresAt - scope.issuedAt > MAX_TASK_SECONDS)
            revert InvalidTaskScope();
        if (scope.lane == MANUAL) {
            if (scope.sessionAgent != address(0) || scope.sessionId != bytes32(0)) revert InvalidTaskScope();
        } else if (scope.lane == AGENT) {
            if (scope.sessionAgent == address(0) || scope.sessionAgent == address(this) ||
                scope.sessionAgent == scope.wallet || scope.sessionId == bytes32(0)) revert InvalidTaskScope();
        } else revert InvalidTaskScope();
        return keccak256(abi.encode(DOMAIN, scope));
    }
}
