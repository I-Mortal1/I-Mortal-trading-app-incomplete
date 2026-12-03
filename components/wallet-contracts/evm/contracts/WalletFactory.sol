// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {DeviceWallet} from "./DeviceWallet.sol";
/// @notice Permissionless deterministic deployment. A front-runner can deploy
/// only the exact same constructor/ownership configuration at the predicted address.
/// Account/device association remains the attested provisioning registry's job.
contract WalletFactory {
    event WalletCreated(address indexed wallet,bytes32 indexed salt);
    function create(bytes32 salt,bytes32 x,bytes32 y,bytes32 ax,bytes32 ay) external returns(address wallet) {
        wallet=address(new DeviceWallet{salt:salt}(x,y,ax,ay)); emit WalletCreated(wallet,salt);
    }
    function predict(bytes32 salt,bytes32 x,bytes32 y,bytes32 ax,bytes32 ay) external view returns(address) {
        bytes32 initHash=keccak256(abi.encodePacked(type(DeviceWallet).creationCode,abi.encode(x,y,ax,ay)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff),address(this),salt,initHash)))));
    }
}
