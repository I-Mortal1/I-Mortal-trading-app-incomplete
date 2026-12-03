// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

interface IScopedSwapAdapterV3 {
    function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut, bytes calldata route) external;
}

/// @notice Recoverable V3 wallet: linked-device public keys plus the fixed TEE
/// gateway may rotate ownership after a delay. No private key is ever copied.
/// Non-upgradeable. Recovery is unavailable until a guardian is approved on-chain.
contract RecoverableDeviceWalletV3 is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;
    bytes32 public ownerX;
    bytes32 public ownerY;
    bytes32 public approvalX;
    bytes32 public approvalY;
    uint256 public deviceNonce;
    uint256 public ownerNonce;
    bool public frozen;
    uint256 public constant MAX_SESSION_DURATION = 186 days;
    uint256 public constant MAX_REVIEW_DURATION = 60 seconds;

    struct Session {
        address agent;
        address adapter;
        bytes32 adapterCodeHash;
        address tokenIn;
        address tokenOut;
        uint128 perTrade;
        uint128 totalBudget;
        uint128 spent;
        uint64 validUntil;
        uint256 minimumRateX18;
        bool revoked;
    }
    mapping(bytes32 => Session) public sessions;
    mapping(bytes32 => uint256) public sessionEpochOf;

    bytes32 private constant CALL_TYPEHASH = keccak256("DeviceCall(address target,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline)");
    bytes32 private constant SESSION_TYPEHASH = keccak256("AgentSession(bytes32 id,address agent,address adapter,bytes32 adapterCodeHash,address tokenIn,address tokenOut,uint128 perTrade,uint128 totalBudget,uint64 validUntil,uint256 minimumRateX18,uint256 nonce,uint256 deadline)");
    bytes32 private constant REVOKE_TYPEHASH = keccak256("RevokeSession(bytes32 id,uint256 nonce,uint256 deadline)");
    bytes32 private constant FREEZE_TYPEHASH = keccak256("Freeze(bool frozen,uint256 nonce,uint256 deadline)");
    bytes32 private constant ROTATE_TYPEHASH = keccak256("RotateApproval(bytes32 x,bytes32 y,uint256 nonce,uint256 deadline)");

    error Unauthorized();
    error InvalidPolicy();
    error InvalidCall();
    error SwapConstraintFailed();
    event DeviceExecuted(address indexed target, uint256 value, uint256 nonce);
    event SessionGranted(bytes32 indexed id, address indexed agent, uint64 validUntil);
    event SessionRevoked(bytes32 indexed id);
    event AgentSwap(bytes32 indexed id, uint256 input, uint256 output);
    event Frozen(bool frozen);
    event ApprovalRotated(bytes32 x, bytes32 y);

    constructor(bytes32 x, bytes32 y, bytes32 ax, bytes32 ay,address gateway,bytes32 policy,
                uint64 delaySeconds,uint64 windowSeconds) EIP712("I-Mortal Recoverable Device Wallet", "3") {
        if (gateway.code.length==0 || policy==bytes32(0) || delaySeconds<1 days || delaySeconds>7 days
                || windowSeconds<1 days || windowSeconds>7 days) revert InvalidPolicy();
        executionGateway=gateway; recoveryPolicyDigest=policy;
        recoveryDelay=delaySeconds; recoveryWindow=windowSeconds; ownerEpoch=1;
        if (!P256.isValidPublicKey(x,y) || !P256.isValidPublicKey(ax,ay) || (x==ax && y==ay)) revert InvalidPolicy();
        ownerX=x; ownerY=y; approvalX=ax; approvalY=ay;
    }
    receive() external payable {}

    /// @dev Derived deployment profiles can require an additional execution boundary.
    function _beforeMutation() internal view {
        if (msg.sender!=executionGateway) revert Unauthorized();
    }
    modifier executionBoundary() { _beforeMutation(); _; }

    /// @dev Native hardware APIs sign SHA-256(exact EIP-712 digest bytes), not
    /// personal_sign and not an arbitrary prehashed digest supplied by a browser.
    function _check(bytes32 structHash, bytes32 x, bytes32 y, bytes calldata signature) private view {
        if (signature.length!=64) revert Unauthorized();
        bytes32 r; bytes32 s;
        assembly ("memory-safe") { r := calldataload(signature.offset) s := calldataload(add(signature.offset,32)) }
        bytes32 h=sha256(abi.encodePacked(_hashTypedDataV4(structHash)));
        if (!P256.verifySolidity(h,r,s,x,y)) revert Unauthorized();
    }
    function _review(uint256 deadline) private view {
        if (deadline<=block.timestamp || deadline>block.timestamp+MAX_REVIEW_DURATION) revert Unauthorized();
    }
    function executeDevice(address target,uint256 value,bytes calldata data,uint256 deadline,bytes calldata signature) external executionBoundary nonReentrant returns(bytes memory) {
        if (frozen || target==address(0) || target==address(this)) revert InvalidCall();
        _review(deadline); uint256 n=deviceNonce;
        _check(keccak256(abi.encode(CALL_TYPEHASH,target,value,keccak256(data),n,deadline)),approvalX,approvalY,signature);
        deviceNonce=n+1;
        (bool ok,bytes memory result)=target.call{value:value}(data);
        if (!ok) revert InvalidCall();
        emit DeviceExecuted(target,value,n); return result;
    }
    function grantSession(bytes32 id,Session calldata p,uint256 deadline,bytes calldata signature) external executionBoundary nonReentrant {
        if (frozen || id==bytes32(0) || sessions[id].agent!=address(0) || p.agent==address(0) || p.agent==address(this) || p.adapter==address(this) || p.adapter.code.length==0 || p.adapter.codehash!=p.adapterCodeHash || p.tokenIn==p.tokenOut || p.tokenIn==address(this) || p.tokenOut==address(this) || p.tokenIn.code.length==0 || p.tokenOut.code.length==0 || p.perTrade==0 || p.totalBudget<p.perTrade || p.spent!=0 || p.revoked || p.validUntil<=block.timestamp || p.validUntil>block.timestamp+MAX_SESSION_DURATION || p.minimumRateX18==0) revert InvalidPolicy();
        _review(deadline); uint256 n=deviceNonce;
        _check(keccak256(abi.encode(SESSION_TYPEHASH,id,p.agent,p.adapter,p.adapterCodeHash,p.tokenIn,p.tokenOut,p.perTrade,p.totalBudget,p.validUntil,p.minimumRateX18,n,deadline)),approvalX,approvalY,signature);
        deviceNonce=n+1; sessions[id]=p; sessionEpochOf[id]=sessionEpoch; emit SessionGranted(id,p.agent,p.validUntil);
    }
    function revokeSession(bytes32 id,uint256 deadline,bytes calldata signature) external executionBoundary nonReentrant {
        _review(deadline); uint256 n=deviceNonce;
        _check(keccak256(abi.encode(REVOKE_TYPEHASH,id,n,deadline)),approvalX,approvalY,signature);
        deviceNonce=n+1; sessions[id].revoked=true; emit SessionRevoked(id);
    }
    function executeAgentSwap(bytes32 id,uint128 amountIn,uint256 minOut,bytes calldata route) external executionBoundary nonReentrant {
        Session storage p=sessions[id];
        if (frozen || p.revoked || p.agent!=msg.sender || sessionEpochOf[id]!=sessionEpoch || block.timestamp>=p.validUntil || amountIn==0 || amountIn>p.perTrade || amountIn>p.totalBudget-p.spent || p.adapter.codehash!=p.adapterCodeHash) revert Unauthorized();
        uint256 floor=Math.mulDiv(amountIn,p.minimumRateX18,1e18,Math.Rounding.Ceil);
        if (minOut<floor) revert SwapConstraintFailed();
        IERC20 input=IERC20(p.tokenIn); IERC20 output=IERC20(p.tokenOut);
        uint256 beforeIn=input.balanceOf(address(this)); uint256 beforeOut=output.balanceOf(address(this));
        p.spent+=amountIn;
        input.forceApprove(p.adapter,amountIn);
        IScopedSwapAdapterV3(p.adapter).swap(p.tokenIn,p.tokenOut,amountIn,minOut,route);
        input.forceApprove(p.adapter,0);
        uint256 afterIn=input.balanceOf(address(this)); uint256 afterOut=output.balanceOf(address(this));
        if (beforeIn<afterIn || beforeIn-afterIn!=amountIn || afterOut<beforeOut || afterOut-beforeOut<minOut) revert SwapConstraintFailed();
        emit AgentSwap(id,amountIn,afterOut-beforeOut);
    }
    /// @notice Owner-key use is explicit emergency governance, never agent trading.
    function setFrozen(bool value,uint256 deadline,bytes calldata signature) external executionBoundary nonReentrant {
        if (!value && pendingRecovery.id!=bytes32(0)) revert InvalidPolicy();
        _review(deadline); uint256 n=ownerNonce;
        _check(keccak256(abi.encode(FREEZE_TYPEHASH,value,n,deadline)),ownerX,ownerY,signature);
        ownerNonce=n+1; frozen=value; emit Frozen(value);
    }
    function rotateApproval(bytes32 x,bytes32 y,uint256 deadline,bytes calldata signature) external executionBoundary nonReentrant {
        if (!frozen || !P256.isValidPublicKey(x,y) || (x==ownerX && y==ownerY) || _activeRecoveryDevice(recoveryDeviceId(x,y))) revert InvalidPolicy();
        _review(deadline); uint256 n=ownerNonce;
        _check(keccak256(abi.encode(ROTATE_TYPEHASH,x,y,n,deadline)),ownerX,ownerY,signature);
        ownerNonce=n+1; deviceNonce+=1; approvalX=x; approvalY=y;
        // Rotation stays frozen. Every previously granted session is invalidated
        // by the epoch below; a rotated key cannot silently revive old agents.
        sessionEpoch+=1; emit ApprovalRotated(x,y);
    }
    uint256 public sessionEpoch;

    address public immutable executionGateway;
    bytes32 public immutable recoveryPolicyDigest;
    uint64 public immutable recoveryDelay;
    uint64 public immutable recoveryWindow;
    uint256 public ownerEpoch;
    uint256 public recoveryNonce;
    uint256 public recoveryDeviceCount;
    uint256 public constant MAX_RECOVERY_DEVICES=8;
    mapping(bytes32=>uint256) public recoveryDeviceEpoch;
    mapping(bytes32=>bool) public recoveryDeviceRevoked;
    struct Recovery {
        bytes32 id;
        bytes32 guardianId;
        bytes32 guardianX;
        bytes32 guardianY;
        bytes32 newOwnerX;
        bytes32 newOwnerY;
        bytes32 newApprovalX;
        bytes32 newApprovalY;
        uint64 readyAt;
        uint64 expiresAt;
    }
    struct ReplacementKeys { bytes32 ownerX; bytes32 ownerY; bytes32 approvalX; bytes32 approvalY; }
    Recovery public pendingRecovery;
    bytes32 private constant GUARDIAN_TYPEHASH=keccak256("RecoveryDevice(bytes32 x,bytes32 y,bool enabled,uint256 epoch,uint256 nonce,uint256 deadline)");
    bytes32 private constant RECOVERY_TYPEHASH=keccak256("RequestRecovery(bytes32 guardianX,bytes32 guardianY,bytes32 newOwnerX,bytes32 newOwnerY,bytes32 newApprovalX,bytes32 newApprovalY,uint256 epoch,uint256 nonce,uint256 deadline,bytes32 policyDigest)");
    bytes32 private constant CANCEL_TYPEHASH=keccak256("CancelRecovery(bytes32 recoveryId,uint256 nonce,uint256 deadline)");
    bytes32 private constant FINALIZE_TYPEHASH=keccak256("FinalizeRecovery(bytes32 recoveryId,uint256 nonce,uint256 deadline)");
    event RecoveryDeviceChanged(bytes32 indexed id,bool enabled,uint256 ownerEpoch);
    event RecoveryRequested(bytes32 indexed id,bytes32 indexed guardianId,uint64 readyAt,uint64 expiresAt);
    event RecoveryCancelled(bytes32 indexed id);
    event OwnerRecovered(bytes32 indexed id,bytes32 ownerX,bytes32 ownerY,uint256 ownerEpoch);

    function recoveryDeviceId(bytes32 x,bytes32 y) public pure returns(bytes32) {
        return keccak256(abi.encode(x,y));
    }
    function _activeRecoveryDevice(bytes32 id) private view returns(bool) {
        return recoveryDeviceEpoch[id]==ownerEpoch && !recoveryDeviceRevoked[id];
    }
    /// @notice Must be completed while an original owner is available. The native
    /// release additionally verifies QR consent, account membership and provenance.
    function setRecoveryDevice(bytes32 x,bytes32 y,bool enabled,uint256 deadline,bytes calldata signature)
        external executionBoundary nonReentrant {
        if (!P256.isValidPublicKey(x,y) || (x==ownerX && y==ownerY) || (x==approvalX && y==approvalY)) revert InvalidPolicy();
        bytes32 id=recoveryDeviceId(x,y);
        if (enabled) {
            if (_activeRecoveryDevice(id) || recoveryDeviceRevoked[id] || recoveryDeviceCount>=MAX_RECOVERY_DEVICES
                    || pendingRecovery.id!=bytes32(0)) revert InvalidPolicy();
        } else if (!_activeRecoveryDevice(id)) revert InvalidPolicy();
        _review(deadline);uint256 n=ownerNonce;
        _check(keccak256(abi.encode(GUARDIAN_TYPEHASH,x,y,enabled,ownerEpoch,n,deadline)),ownerX,ownerY,signature);
        ownerNonce=n+1;
        if (enabled) { recoveryDeviceEpoch[id]=ownerEpoch; recoveryDeviceCount+=1; }
        else { recoveryDeviceRevoked[id]=true; recoveryDeviceCount-=1; }
        emit RecoveryDeviceChanged(id,enabled,ownerEpoch);
    }
    /// @notice Three possession proofs: enrolled linked device and both fresh
    /// replacement keys. The exact TEE permit is an additional mandatory check.
    /// Pending recovery freezes spending and invalidates every agent session.
    function requestRecovery(bytes32 gx,bytes32 gy,ReplacementKeys calldata keys,uint256 deadline,
            bytes calldata guardianSignature,bytes calldata newOwnerSignature,bytes calldata newApprovalSignature)
        external executionBoundary nonReentrant {
        bytes32 id=recoveryDeviceId(gx,gy);
        if (!_activeRecoveryDevice(id) || (pendingRecovery.id!=bytes32(0) && block.timestamp<pendingRecovery.expiresAt)
                || !P256.isValidPublicKey(keys.ownerX,keys.ownerY) || !P256.isValidPublicKey(keys.approvalX,keys.approvalY)
                || (keys.ownerX==keys.approvalX && keys.ownerY==keys.approvalY)
                || (keys.ownerX==ownerX && keys.ownerY==ownerY) || (keys.ownerX==approvalX && keys.ownerY==approvalY)
                || (keys.approvalX==ownerX && keys.approvalY==ownerY) || (keys.approvalX==approvalX && keys.approvalY==approvalY)
                || _activeRecoveryDevice(recoveryDeviceId(keys.ownerX,keys.ownerY))
                || _activeRecoveryDevice(recoveryDeviceId(keys.approvalX,keys.approvalY))) revert InvalidPolicy();
        _review(deadline);
        bytes32 h=keccak256(abi.encode(RECOVERY_TYPEHASH,gx,gy,keys.ownerX,keys.ownerY,keys.approvalX,keys.approvalY,
                                      ownerEpoch,recoveryNonce,deadline,recoveryPolicyDigest));
        _check(h,gx,gy,guardianSignature);_check(h,keys.ownerX,keys.ownerY,newOwnerSignature);
        _check(h,keys.approvalX,keys.approvalY,newApprovalSignature);
        recoveryNonce+=1;deviceNonce+=1;sessionEpoch+=1;frozen=true;
        if (block.timestamp>type(uint64).max-uint256(recoveryDelay)-uint256(recoveryWindow)) revert InvalidPolicy();
        uint64 ready=uint64(block.timestamp)+recoveryDelay;
        uint64 expiry=ready+recoveryWindow;
        bytes32 requestId=_hashTypedDataV4(h);
        pendingRecovery=Recovery(requestId,id,gx,gy,keys.ownerX,keys.ownerY,keys.approvalX,keys.approvalY,ready,expiry);
        emit Frozen(true);emit RecoveryRequested(requestId,id,ready,expiry);
    }
    /// @notice Either the current owner or initiating linked device may cancel;
    /// cancellation stays frozen and never revives old agents or approvals.
    function cancelRecovery(bool byOwner,uint256 deadline,bytes calldata signature)
        external executionBoundary nonReentrant {
        Recovery memory r=pendingRecovery;
        if (r.id==bytes32(0)) revert InvalidPolicy();
        _review(deadline);
        bytes32 h=keccak256(abi.encode(CANCEL_TYPEHASH,r.id,recoveryNonce,deadline));
        if (byOwner) _check(h,ownerX,ownerY,signature);
        else _check(h,r.guardianX,r.guardianY,signature);
        recoveryNonce+=1;delete pendingRecovery;emit RecoveryCancelled(r.id);
    }
    /// @notice Same contract/address/balances, different public ownership keys.
    /// Fresh replacement-device signatures are required AFTER the waiting period.
    /// No funds move here. All prior guardian grants and agent sessions expire.
    function finalizeRecovery(uint256 deadline,bytes calldata newOwnerSignature,bytes calldata newApprovalSignature)
        external executionBoundary nonReentrant {
        Recovery memory r=pendingRecovery;
        if (r.id==bytes32(0) || !_activeRecoveryDevice(r.guardianId)
                || block.timestamp<r.readyAt || block.timestamp>=r.expiresAt) revert InvalidPolicy();
        _review(deadline);
        bytes32 h=keccak256(abi.encode(FINALIZE_TYPEHASH,r.id,recoveryNonce,deadline));
        _check(h,r.newOwnerX,r.newOwnerY,newOwnerSignature);_check(h,r.newApprovalX,r.newApprovalY,newApprovalSignature);
        ownerX=r.newOwnerX;ownerY=r.newOwnerY;approvalX=r.newApprovalX;approvalY=r.newApprovalY;
        ownerNonce+=1;deviceNonce+=1;recoveryNonce+=1;sessionEpoch+=1;ownerEpoch+=1;recoveryDeviceCount=0;
        delete pendingRecovery; // stays frozen until new owner explicitly unfreezes
        emit OwnerRecovered(r.id,ownerX,ownerY,ownerEpoch);emit ApprovalRotated(approvalX,approvalY);
    }
}
