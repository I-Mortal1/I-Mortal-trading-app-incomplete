// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {I_Mortal_TaskScopeCandidate} from "./I_Mortal_TaskScopeCandidate.sol";

/// @title I_Mortal task state candidate
/// @notice UNSELECTED abstract state only: no public enrollment/execution method,
/// accepting authorization implementation, threshold verifier or private material.
abstract contract I_Mortal_TaskStateCandidate {
    struct WalletProfile {
        bytes32 codeHash;
        bytes32 participantSetDigest;
        bytes32 attestedRuntimeDigest;
        bool retired;
    }
    struct AgentSession {
        address agent;
        uint64 expiresAt;
        bool revoked;
    }
    enum TaskOutcome { None, Consumed, Succeeded, Failed }
    struct TaskRecord {
        bytes32 scopeDigest;
        bytes32 requestId;
        TaskOutcome outcome;
        bytes32 resultDigest;
    }
    mapping(address => mapping(bytes32 => TaskRecord)) public taskRecords;
    bool public executionSuspended = true;
    uint256 public nextControlNonce;
    bytes32 public immutable activePolicyDigest;
    uint64 public immutable activePolicyEpoch;
    mapping(address => WalletProfile) public walletProfiles;
    mapping(address => uint256) public nextNonce;
    mapping(address => mapping(bytes32 => bool)) public usedTask;
    mapping(address => mapping(bytes32 => bool)) public usedRequest;
    mapping(bytes32 => bool) public usedTaskPublicKey;
    mapping(address => mapping(bytes32 => AgentSession)) public agentSessions;
    error InvalidTaskState();
    event TaskConsumed(address indexed wallet, bytes32 indexed taskId, bytes32 indexed requestId, uint256 nonce, bytes32 scopeDigest);

    event ExecutionSuspensionChanged(bool suspended, uint256 controlNonce);
    event TaskTerminal(address indexed wallet, bytes32 indexed taskId, bytes32 indexed requestId, TaskOutcome outcome, bytes32 resultDigest);

    constructor(bytes32 policy, uint64 epoch) {
        if (policy == bytes32(0) || epoch == 0) revert InvalidTaskState();
        activePolicyDigest = policy;
        activePolicyEpoch = epoch;
    }
    // No default/Boolean approval. Future fixed, independently reviewed code must
    // verify exact threshold/proof/current-trust authorization from protected IPC.
    function _requireEnrollmentAuthorization(bytes32 operationDigest, bytes calldata proof) internal view virtual;
    function _requireTaskAuthorization(bytes32 scopeDigest, bytes calldata proof) internal view virtual;

    // Internal only; no caller Boolean or default proof can authorize a change.
    // The independent authorization implementation must verify this exact domain,
    // operation, desired state and one-use control nonce under its admin policy.
    function _setExecutionSuspended(bool value, uint64 issuedAt, uint64 expiresAt, bytes calldata proof) internal {
        if (executionSuspended == value || issuedAt == 0 || issuedAt > block.timestamp ||
            expiresAt <= block.timestamp || expiresAt <= issuedAt || expiresAt - issuedAt > 60)
            revert InvalidTaskState();
        uint256 controlNonce = nextControlNonce;
        _requireEnrollmentAuthorization(keccak256(abi.encode("I_Mortal:ExecutionSuspension:v2",
            block.chainid, address(this), value, controlNonce, issuedAt, expiresAt, activePolicyDigest, activePolicyEpoch)), proof);
        nextControlNonce = controlNonce + 1;
        executionSuspended = value;
        emit ExecutionSuspensionChanged(value, controlNonce);
    }

    function _registerWallet(address wallet, bytes32 codeHash, bytes32 participants, bytes32 runtime, bytes calldata proof) internal {
        if (wallet == address(0) || wallet == address(this) || wallet.code.length == 0 ||
            codeHash == bytes32(0) || wallet.codehash != codeHash || participants == bytes32(0) ||
            runtime == bytes32(0) || walletProfiles[wallet].codeHash != bytes32(0)) revert InvalidTaskState();
        _requireEnrollmentAuthorization(keccak256(abi.encode("I_Mortal:RegisterWallet:v1", block.chainid, address(this), wallet, codeHash, participants, runtime, activePolicyDigest, activePolicyEpoch)), proof);
        walletProfiles[wallet] = WalletProfile(codeHash, participants, runtime, false);
    }
    function _retireWallet(address wallet, bytes calldata proof) internal {
        WalletProfile storage profile = walletProfiles[wallet];
        if (profile.codeHash == bytes32(0) || profile.retired) revert InvalidTaskState();
        _requireEnrollmentAuthorization(keccak256(abi.encode("I_Mortal:RetireWallet:v1", block.chainid, address(this), wallet, activePolicyDigest, activePolicyEpoch)), proof);
        profile.retired = true; // Never clear nonces, request/task history or enrollment.
    }
    function _registerAgentSession(address wallet, bytes32 sessionId, address agent, uint64 expiry, bytes calldata proof) internal {
        WalletProfile storage profile = walletProfiles[wallet];
        if (profile.codeHash == bytes32(0) || profile.retired || sessionId == bytes32(0) ||
            agent == address(0) || agent == address(this) || agent == wallet || expiry <= block.timestamp ||
            expiry > block.timestamp + 186 days || agentSessions[wallet][sessionId].agent != address(0)) revert InvalidTaskState();
        _requireEnrollmentAuthorization(keccak256(abi.encode("I_Mortal:AgentSession:v1", block.chainid, address(this), wallet, sessionId, agent, expiry, activePolicyDigest, activePolicyEpoch)), proof);
        agentSessions[wallet][sessionId] = AgentSession(agent, expiry, false);
    }
    function _revokeAgentSession(address wallet, bytes32 sessionId, bytes calldata proof) internal {
        AgentSession storage session = agentSessions[wallet][sessionId];
        if (session.agent == address(0) || session.revoked) revert InvalidTaskState();
        _requireEnrollmentAuthorization(keccak256(abi.encode("I_Mortal:RevokeSession:v1", block.chainid, address(this), wallet, sessionId, activePolicyDigest, activePolicyEpoch)), proof);
        session.revoked = true; // Same session identifier can never be re-registered.
    }
    function _consumeTask(I_Mortal_TaskScopeCandidate.TaskScope memory scope, bytes32 actualCallHash, bytes calldata proof) internal returns (bytes32 digest) {
        if (executionSuspended) revert InvalidTaskState();
        WalletProfile storage profile = walletProfiles[scope.wallet];
        if (profile.codeHash == bytes32(0) || profile.retired || scope.wallet.codehash != profile.codeHash ||
            scope.participantSetDigest != profile.participantSetDigest || scope.attestedRuntimeDigest != profile.attestedRuntimeDigest ||
            usedTask[scope.wallet][scope.taskId] || usedRequest[scope.wallet][scope.requestId] ||
            usedTaskPublicKey[scope.taskPublicKeyDigest]) revert InvalidTaskState();
        digest = I_Mortal_TaskScopeCandidate.validateAndHash(scope, actualCallHash, nextNonce[scope.wallet], activePolicyDigest, activePolicyEpoch);
        if (scope.lane == 2) {
            AgentSession storage session = agentSessions[scope.wallet][scope.sessionId];
            if (session.agent == address(0) || session.revoked || session.agent != scope.sessionAgent ||
                block.timestamp >= session.expiresAt || scope.expiresAt > session.expiresAt) revert InvalidTaskState();
        }
        _requireTaskAuthorization(digest, proof);
        // Primitives only passed to verifier; no memory scope may be rewritten.
        // No external effect here. Future gateway must consume before its effect
        // and reconcile submitted/uncertain effects; do not expose this as approval.
        nextNonce[scope.wallet] = scope.nonce + 1;
        usedTask[scope.wallet][scope.taskId] = true;
        usedRequest[scope.wallet][scope.requestId] = true;
        usedTaskPublicKey[scope.taskPublicKeyDigest] = true;
        taskRecords[scope.wallet][scope.taskId] = TaskRecord(digest, scope.requestId, TaskOutcome.Consumed, bytes32(0));
        emit TaskConsumed(scope.wallet, scope.taskId, scope.requestId, scope.nonce, digest);
    }
    // Accounting only: a future independently reviewed executor must derive the
    // outcome from its own bounded action result, never a caller approval flag.
    // This does not prevent an outer EVM revert from rolling back consumption.
    function _recordTaskTerminal(address wallet, bytes32 taskId, bytes32 requestId,
        bytes32 scopeDigest, TaskOutcome outcome, bytes32 resultDigest) internal {
        TaskRecord storage record = taskRecords[wallet][taskId];
        if (record.outcome != TaskOutcome.Consumed || record.scopeDigest != scopeDigest ||
            record.requestId != requestId || scopeDigest == bytes32(0) ||
            (outcome != TaskOutcome.Succeeded && outcome != TaskOutcome.Failed) ||
            resultDigest == bytes32(0)) revert InvalidTaskState();
        record.outcome = outcome;
        record.resultDigest = resultDigest;
        emit TaskTerminal(wallet, taskId, requestId, outcome, resultDigest);
    }
}
