// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

interface IFeeWalletRegistry { function wallets(address wallet) external view returns (bool); }
interface IFeeWalletStatus { function frozen() external view returns (bool); }

/// @notice Optional, non-upgradeable Base fee module. Wallets must EXPLICITLY
/// authorize a bounded charge count/expiry AND approve a bounded USDC allowance.
/// No owner/device key is accepted here. All addresses/transfers are public.
/// @dev A protected, separately enrolled fee signer must verify the canonical
/// completed live I-Mortal agent order, finality, current user grant, exact token
/// and firm quote. agentGrantRef/agentExecutionDigest must independently resolve
/// to approved protected agent execution; nonzero bytes are NOT that proof.
/// A signature is not itself proof of a CEX fill or hardware/workload attestation.
contract CompletedTradeFeeCollector is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;
    address public constant USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    uint256 public constant CHAIN_ID = 8453;
    uint256 public constant GROSS_FEE = 50_000; // 0.05 native USDC (6 decimals).
    uint256 public constant MAX_GRANT_DURATION = 186 days;
    address public immutable registry;
    address public immutable feeSigner;
    address public immutable treasury;
    address public immutable relayer;
    struct Authorization { uint256 version; uint32 maximumCharges; uint32 charged; uint64 expiresAt; uint64 authorizedAt; }
    mapping(address => Authorization) public authorizations;
    mapping(bytes32 => bool) public collected;
    struct Quote {
        address wallet;
        uint256 authorizationVersion;
        bytes32 venueRef;
        bytes32 sourceAccountRef;
        bytes32 orderRef;
        bytes32 receiptDigest;
        bytes32 agentGrantRef;
        bytes32 agentExecutionDigest;
        uint256 gasReimbursement;
        uint256 providerCost;
        uint64 completedAt;
        uint64 validAfter;
        uint64 deadline;
    }
    bytes32 private constant QUOTE_TYPEHASH = keccak256("CompletedTradeFee(address wallet,uint256 authorizationVersion,bytes32 venueRef,bytes32 sourceAccountRef,bytes32 orderRef,bytes32 receiptDigest,bytes32 agentGrantRef,bytes32 agentExecutionDigest,uint256 gasReimbursement,uint256 providerCost,uint64 completedAt,uint64 validAfter,uint64 deadline)");
    error Denied();
    event FeeAuthorized(address indexed wallet, uint256 version, uint32 maximumCharges, uint64 expiresAt);
    event FeeRevoked(address indexed wallet, uint256 version);
    event FeeCollected(address indexed wallet, bytes32 indexed tradeKey, uint256 gross, uint256 gasReimbursement, uint256 providerCost, uint256 netCommission);
    constructor(address gatewayRegistry, address protectedFeeSigner, address commissionRecipient, address gasRelayer)
        EIP712("I-Mortal Completed Trade Fee", "2") {
        if (block.chainid != CHAIN_ID || gatewayRegistry.code.length == 0 || USDC.code.length == 0 ||
            IERC20Metadata(USDC).decimals() != 6 || protectedFeeSigner == address(0) ||
            commissionRecipient == address(0) || gasRelayer == address(0) || commissionRecipient == gasRelayer || protectedFeeSigner == commissionRecipient || protectedFeeSigner == gasRelayer || protectedFeeSigner == address(this) ||
            commissionRecipient == address(this) || gasRelayer == address(this)) revert Denied();
        registry = gatewayRegistry; feeSigner = protectedFeeSigner; treasury = commissionRecipient; relayer = gasRelayer;
    }
    /// @notice Invoke through the registered wallet's existing signed executeDevice
    /// path. Grant replacement never resets lifetime trade replay protection.
    function authorize(uint32 maximumCharges, uint64 expiresAt) external nonReentrant {
        if (!IFeeWalletRegistry(registry).wallets(msg.sender) || IFeeWalletStatus(msg.sender).frozen() ||
            maximumCharges == 0 || maximumCharges > 1_000_000 || expiresAt <= block.timestamp ||
            expiresAt > block.timestamp + MAX_GRANT_DURATION) revert Denied();
        Authorization storage a = authorizations[msg.sender];
        a.version++; a.maximumCharges = maximumCharges; a.charged = 0; a.expiresAt = expiresAt; a.authorizedAt = uint64(block.timestamp);
        emit FeeAuthorized(msg.sender, a.version, maximumCharges, expiresAt);
    }
    function revoke() external nonReentrant {
        if (!IFeeWalletRegistry(registry).wallets(msg.sender)) revert Denied();
        Authorization storage a = authorizations[msg.sender]; a.version++; a.expiresAt = 0;
        emit FeeRevoked(msg.sender, a.version);
    }
    function tradeKey(Quote calldata q) public pure returns (bytes32) {
        // Canonical venue/source/order identity survives wallet migration too.
        return keccak256(abi.encode(q.venueRef, q.sourceAccountRef, q.orderRef));
    }
    function quoteDigest(Quote calldata q) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(QUOTE_TYPEHASH,q.wallet,q.authorizationVersion,q.venueRef,
            q.sourceAccountRef,q.orderRef,q.receiptDigest,q.agentGrantRef,q.agentExecutionDigest,q.gasReimbursement,q.providerCost,q.completedAt,q.validAfter,q.deadline)));
    }
    function collect(Quote calldata q, bytes calldata signature) external nonReentrant {
        Authorization storage a = authorizations[q.wallet];
        if (block.chainid != CHAIN_ID || msg.sender != relayer || !IFeeWalletRegistry(registry).wallets(q.wallet) ||
            IFeeWalletStatus(q.wallet).frozen() || a.version != q.authorizationVersion || a.expiresAt <= block.timestamp ||
            a.charged >= a.maximumCharges || q.deadline > a.expiresAt || q.completedAt == 0 ||
            q.completedAt < a.authorizedAt || q.completedAt > q.validAfter || q.validAfter > block.timestamp || q.deadline <= block.timestamp ||
            q.deadline > uint256(q.validAfter) + 120 || q.venueRef == bytes32(0) || q.sourceAccountRef == bytes32(0) ||
            q.orderRef == bytes32(0) || q.receiptDigest == bytes32(0) || q.agentGrantRef == bytes32(0) || q.agentExecutionDigest == bytes32(0) ||
            q.gasReimbursement >= GROSS_FEE || q.providerCost >= GROSS_FEE - q.gasReimbursement) revert Denied();
        bytes32 key = tradeKey(q);
        if (collected[key] || ECDSA.recover(quoteDigest(q), signature) != feeSigner) revert Denied();
        // Consume before token interaction; any transfer failure reverts all state
        // and both transfers atomically. No extra debit, arbitrary token or sweep.
        collected[key] = true; a.charged++;
        uint256 costs = q.gasReimbursement + q.providerCost;
        IERC20(USDC).safeTransferFrom(q.wallet, treasury, GROSS_FEE - costs);
        if (costs != 0) IERC20(USDC).safeTransferFrom(q.wallet, relayer, costs);
        emit FeeCollected(q.wallet, key, GROSS_FEE, q.gasReimbursement, q.providerCost, GROSS_FEE - costs);
    }
}
