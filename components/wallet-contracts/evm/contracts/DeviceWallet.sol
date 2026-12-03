// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

interface IScopedSwapAdapter {
    function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut, bytes calldata route) external;
}

/// @notice Device-controlled wallet. Public keys and policy are public on-chain;
/// private keys are never accepted or stored. Hardware custody is verified by
/// native provisioning, not inferred from a P-256 signature by this contract.
/// @dev Non-upgradeable. Agent authority is token-for-token swap only. No agent
/// withdrawal, arbitrary call, delegatecall, admin or unlimited approval path.
contract DeviceWallet is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;
    bytes32 public immutable ownerX;
    bytes32 public immutable ownerY;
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

    constructor(bytes32 x, bytes32 y, bytes32 ax, bytes32 ay) EIP712("I-Mortal Device Wallet", "1") {
        if (!P256.isValidPublicKey(x,y) || !P256.isValidPublicKey(ax,ay) || (x==ax && y==ay)) revert InvalidPolicy();
        ownerX=x; ownerY=y; approvalX=ax; approvalY=ay;
    }
    receive() external payable {}

    /// @dev Derived deployment profiles can require an additional execution boundary.
    function _beforeMutation() internal view virtual {}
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
        IScopedSwapAdapter(p.adapter).swap(p.tokenIn,p.tokenOut,amountIn,minOut,route);
        input.forceApprove(p.adapter,0);
        uint256 afterIn=input.balanceOf(address(this)); uint256 afterOut=output.balanceOf(address(this));
        if (beforeIn<afterIn || beforeIn-afterIn!=amountIn || afterOut<beforeOut || afterOut-beforeOut<minOut) revert SwapConstraintFailed();
        emit AgentSwap(id,amountIn,afterOut-beforeOut);
    }
    /// @notice Owner-key use is explicit emergency governance, never agent trading.
    function setFrozen(bool value,uint256 deadline,bytes calldata signature) external executionBoundary nonReentrant {
        _review(deadline); uint256 n=ownerNonce;
        _check(keccak256(abi.encode(FREEZE_TYPEHASH,value,n,deadline)),ownerX,ownerY,signature);
        ownerNonce=n+1; frozen=value; emit Frozen(value);
    }
    function rotateApproval(bytes32 x,bytes32 y,uint256 deadline,bytes calldata signature) external executionBoundary nonReentrant {
        if (!frozen || !P256.isValidPublicKey(x,y) || (x==ownerX && y==ownerY)) revert InvalidPolicy();
        _review(deadline); uint256 n=ownerNonce;
        _check(keccak256(abi.encode(ROTATE_TYPEHASH,x,y,n,deadline)),ownerX,ownerY,signature);
        ownerNonce=n+1; deviceNonce+=1; approvalX=x; approvalY=y;
        // Rotation stays frozen. Every previously granted session is invalidated
        // by the epoch below; a rotated key cannot silently revive old agents.
        sessionEpoch+=1; emit ApprovalRotated(x,y);
    }
    uint256 public sessionEpoch;
}
