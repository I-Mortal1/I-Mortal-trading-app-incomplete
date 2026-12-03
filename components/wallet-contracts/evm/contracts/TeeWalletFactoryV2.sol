// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {DeviceWallet} from "./DeviceWallet.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @notice V2 uses independent per-wallet permit nonces and EIP712 domain version 2.
/// Existing V1 deployments are immutable and are not upgraded by this source.
/// @notice Public-signature enforcement only; this contract does not verify a
/// hardware quote. Provisioning MUST bind signer to independently verified TEE
/// evidence and the approved workload before a factory is deployed or funded.
contract TeeExecutionGatewayV2 is EIP712, ReentrancyGuard {
    address public immutable teeSigner;
    address public immutable factory;
    bytes32 public immutable policyDigest;
    mapping(address => uint256) public nonces;
    mapping(address => bool) public wallets;
    bytes32 private constant PERMIT_TYPEHASH = keccak256("TeeExecution(address wallet,bytes32 dataHash,uint256 nonce,uint256 deadline,bytes32 policyDigest)");
    error Denied();
    event Executed(address indexed wallet, uint256 indexed nonce, bytes32 dataHash);
    constructor(address signer, bytes32 policy) EIP712("I-Mortal TEE Execution", "2") {
        if (signer==address(0) || policy==bytes32(0)) revert Denied();
        teeSigner=signer; policyDigest=policy; factory=msg.sender;
    }
    function register(address wallet) external {
        if (msg.sender!=factory || wallet.code.length==0 || wallets[wallet]) revert Denied();
        wallets[wallet]=true;
    }
    /// @dev Permissionless submission, exact TEE authorization. No private key,
    /// value forwarding, signer rotation, generic admin or arbitrary target path.
    function execute(address wallet, bytes calldata data, uint256 deadline, bytes calldata signature) external nonReentrant returns(bytes memory) {
        if (!wallets[wallet] || data.length<4 || deadline<=block.timestamp || deadline>block.timestamp+60 seconds) revert Denied();
        uint256 n=nonces[wallet];
        bytes32 digest=_hashTypedDataV4(keccak256(abi.encode(PERMIT_TYPEHASH,wallet,keccak256(data),n,deadline,policyDigest)));
        if (ECDSA.recover(digest,signature)!=teeSigner) revert Denied();
        nonces[wallet]=n+1;
        (bool ok, bytes memory result)=wallet.call(data);
        if (!ok) { assembly ("memory-safe") { revert(add(result,32),mload(result)) } }
        emit Executed(wallet,n,keccak256(data)); return result;
    }
}

/// @notice All six inherited wallet mutations additionally require the fixed
/// gateway, including owner emergency actions. Loss of TEE availability blocks
/// these actions too. User/owner signatures remain required by DeviceWallet.
contract TeeDeviceWalletV2 is DeviceWallet {
    address public immutable executionGateway;
    constructor(bytes32 x,bytes32 y,bytes32 ax,bytes32 ay,address gateway) DeviceWallet(x,y,ax,ay) {
        if (gateway.code.length==0) revert InvalidPolicy();
        executionGateway=gateway;
    }
    function _beforeMutation() internal view override {
        if (msg.sender!=executionGateway) revert Unauthorized();
    }
}

/// @notice Fixed release profile. Developer authority deploys new wallets but
/// cannot upgrade them, rotate the TEE signer, or spend without wallet signatures.
/// There is no owner setter or administrative spending/recovery function.
contract TeeWalletFactoryV2 {
    address public immutable developer;
    TeeExecutionGatewayV2 public immutable gateway;
    event WalletCreated(address indexed wallet, bytes32 indexed salt);
    error Denied();
    constructor(address developerAuthority,address attestedTeeSigner,bytes32 policyDigest) {
        if (developerAuthority==address(0)) revert Denied();
        developer=developerAuthority;
        gateway=new TeeExecutionGatewayV2(attestedTeeSigner,policyDigest);
    }
    function create(bytes32 salt,bytes32 x,bytes32 y,bytes32 ax,bytes32 ay) external returns(address wallet) {
        if (msg.sender!=developer) revert Denied();
        wallet=address(new TeeDeviceWalletV2{salt:salt}(x,y,ax,ay,address(gateway)));
        gateway.register(wallet); emit WalletCreated(wallet,salt);
    }
    function predict(bytes32 salt,bytes32 x,bytes32 y,bytes32 ax,bytes32 ay) external view returns(address) {
        bytes32 initHash=keccak256(abi.encodePacked(type(TeeDeviceWalletV2).creationCode,abi.encode(x,y,ax,ay,address(gateway))));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff),address(this),salt,initHash)))));
    }
}
