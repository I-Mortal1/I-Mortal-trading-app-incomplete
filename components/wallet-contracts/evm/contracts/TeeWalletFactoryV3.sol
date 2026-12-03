// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {RecoverableDeviceWalletV3} from "./RecoverableDeviceWalletV3.sol";
import {TeeExecutionGatewayV2} from "./TeeWalletFactoryV2.sol";

/// @notice New deployments only. No upgrade/migration of old immutable wallets.
/// Recovery and all spending require the fixed attested gateway. Public-key
/// signatures do not themselves prove email, hardware provenance or attestation.
contract TeeWalletFactoryV3 {
    address public immutable developer;
    TeeExecutionGatewayV2 public immutable gateway;
    bytes32 public immutable recoveryPolicyDigest;
    uint64 public immutable recoveryDelay;
    uint64 public immutable recoveryWindow;
    event WalletCreated(address indexed wallet,bytes32 indexed salt);
    error Denied();
    constructor(address developerAuthority,address attestedTeeSigner,bytes32 policyDigest,
                uint64 delaySeconds,uint64 windowSeconds) {
        if (developerAuthority==address(0) || delaySeconds<1 days || delaySeconds>7 days
                || windowSeconds<1 days || windowSeconds>7 days) revert Denied();
        developer=developerAuthority;recoveryPolicyDigest=policyDigest;
        recoveryDelay=delaySeconds;recoveryWindow=windowSeconds;
        gateway=new TeeExecutionGatewayV2(attestedTeeSigner,policyDigest);
    }
    function create(bytes32 salt,bytes32 x,bytes32 y,bytes32 ax,bytes32 ay) external returns(address wallet) {
        if (msg.sender!=developer) revert Denied();
        wallet=address(new RecoverableDeviceWalletV3{salt:salt}(x,y,ax,ay,address(gateway),recoveryPolicyDigest,recoveryDelay,recoveryWindow));
        gateway.register(wallet);emit WalletCreated(wallet,salt);
    }
    function predict(bytes32 salt,bytes32 x,bytes32 y,bytes32 ax,bytes32 ay) external view returns(address) {
        bytes32 initHash=keccak256(abi.encodePacked(type(RecoverableDeviceWalletV3).creationCode,
            abi.encode(x,y,ax,ay,address(gateway),recoveryPolicyDigest,recoveryDelay,recoveryWindow)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff),address(this),salt,initHash)))));
    }
}
