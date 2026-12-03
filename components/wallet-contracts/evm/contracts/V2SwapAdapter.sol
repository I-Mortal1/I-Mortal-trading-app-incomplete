// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
interface IV2Router {
    function swapExactTokensForTokens(uint256,uint256,address[] calldata,address,uint256) external returns(uint256[] memory);
}
/// @notice Explicit V2-style router adapter. Does not claim V3/V4/Universal Router
/// support. The route is only an address path and deadline, never arbitrary calldata.
contract V2SwapAdapter is ReentrancyGuard {
    using SafeERC20 for IERC20;
    address public immutable router;
    bytes32 public immutable routerCodeHash;
    error InvalidRoute();
    constructor(address target,bytes32 expectedHash) {
        if(target.code.length==0 || target.codehash!=expectedHash) revert InvalidRoute();
        router=target; routerCodeHash=expectedHash;
    }
    function swap(address tokenIn,address tokenOut,uint256 amountIn,uint256 minOut,bytes calldata route) external nonReentrant {
        (address[] memory path,uint256 deadline)=abi.decode(route,(address[],uint256));
        if(router.codehash!=routerCodeHash || path.length<2 || path.length>5 || path[0]!=tokenIn || path[path.length-1]!=tokenOut || tokenIn==tokenOut || deadline<block.timestamp || deadline>block.timestamp+5 minutes || amountIn==0 || minOut==0) revert InvalidRoute();
        IERC20 input=IERC20(tokenIn); uint256 beforeAmount=input.balanceOf(address(this));
        input.safeTransferFrom(msg.sender,address(this),amountIn);
        if(input.balanceOf(address(this))-beforeAmount!=amountIn) revert InvalidRoute();
        input.forceApprove(router,amountIn);
        IV2Router(router).swapExactTokensForTokens(amountIn,minOut,path,msg.sender,deadline);
        input.forceApprove(router,0);
        if(input.balanceOf(address(this))!=beforeAmount) revert InvalidRoute();
    }
}
