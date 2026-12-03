// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

interface IScopedPermit2 {function approve(address token,address spender,uint160 amount,uint48 expiration) external;}
interface IScopedUniversalRouter {function execute(bytes calldata commands,bytes[] calldata inputs,uint256 deadline) external payable;}
interface IScopedAerodromeRouter {
    struct Route {address from;address to;bool stable;address factory;}
    function swapExactTokensForTokens(uint256,uint256,Route[] calldata,address,uint256) external returns(uint256[] memory);
}
interface IScopedCurvePool {
    function coins(uint256) external view returns(address);
    function exchange(int128,int128,uint256,uint256,address) external returns(uint256);
}

/// @notice Narrow ERC20 exact-input session adapter. No arbitrary target/call,
/// native currency, V4, multi-hop or rebasing/fee-on-transfer input. Deployment
/// review must separately reject unpinned proxy implementation changes.
contract ScopedDexSwapAdapter is ReentrancyGuard {
    using SafeERC20 for IERC20;
    enum Profile {UniswapV3,Aerodrome,Curve,UniswapV3Router212}
    Profile public immutable profile;
    address public immutable router;
    bytes32 public immutable routerCodeHash;
    address public immutable permit2;
    bytes32 public immutable permit2CodeHash;
    address public immutable factory;
    bytes32 public immutable factoryCodeHash;
    error InvalidRoute();

    constructor(Profile selected,address target,bytes32 targetHash,address permit,bytes32 permitHash,address poolFactory,bytes32 poolFactoryHash) {
        if(target.code.length==0 || target.codehash!=targetHash) revert InvalidRoute();
        if(selected==Profile.UniswapV3 || selected==Profile.UniswapV3Router212) {
            if(permit.code.length==0 || permit.codehash!=permitHash || poolFactory!=address(0) || poolFactoryHash!=bytes32(0)) revert InvalidRoute();
        } else if(selected==Profile.Aerodrome) {
            if(poolFactory.code.length==0 || poolFactory.codehash!=poolFactoryHash || permit!=address(0) || permitHash!=bytes32(0)) revert InvalidRoute();
        } else if(permit!=address(0) || permitHash!=bytes32(0) || poolFactory!=address(0) || poolFactoryHash!=bytes32(0)) revert InvalidRoute();
        profile=selected;router=target;routerCodeHash=targetHash;
        permit2=permit;permit2CodeHash=permitHash;factory=poolFactory;factoryCodeHash=poolFactoryHash;
    }

    function swap(address tokenIn,address tokenOut,uint256 amountIn,uint256 minOut,bytes calldata route) external nonReentrant {
        if(router.codehash!=routerCodeHash || tokenIn==tokenOut || tokenIn.code.length==0 || tokenOut.code.length==0 || amountIn==0 || minOut==0) revert InvalidRoute();
        uint256 deadline;
        bool uniswap = profile==Profile.UniswapV3 || profile==Profile.UniswapV3Router212;
        if(uniswap) {if(route.length!=64) revert InvalidRoute();(,deadline)=abi.decode(route,(uint24,uint256));}
        else if(profile==Profile.Aerodrome) {if(route.length!=64) revert InvalidRoute();(,deadline)=abi.decode(route,(bool,uint256));}
        else {if(route.length!=96) revert InvalidRoute();(,,deadline)=abi.decode(route,(int128,int128,uint256));}
        if(deadline<block.timestamp || deadline>block.timestamp+5 minutes || deadline>type(uint48).max) revert InvalidRoute();
        IERC20 input=IERC20(tokenIn);
        uint256 inputBefore=input.balanceOf(address(this));
        uint256 outputBefore=IERC20(tokenOut).balanceOf(msg.sender);
        input.safeTransferFrom(msg.sender,address(this),amountIn);
        if(input.balanceOf(address(this))-inputBefore!=amountIn) revert InvalidRoute();
        if(uniswap) {
            (uint24 fee,)=abi.decode(route,(uint24,uint256));
            if((fee!=100 && fee!=500 && fee!=3000 && fee!=10000) || amountIn>type(uint160).max || permit2.codehash!=permit2CodeHash) revert InvalidRoute();
            input.forceApprove(permit2,amountIn);
            IScopedPermit2(permit2).approve(tokenIn,router,uint160(amountIn),uint48(deadline));
            bytes[] memory inputs=new bytes[](1);
            bytes memory path=abi.encodePacked(tokenIn,fee,tokenOut);
            if(profile==Profile.UniswapV3Router212) {
                uint256[] memory minHopPriceX36=new uint256[](1);
                minHopPriceX36[0]=Math.mulDiv(minOut,1e36,amountIn);
                if(minHopPriceX36[0]==0) revert InvalidRoute();
                inputs[0]=abi.encode(msg.sender,amountIn,minOut,path,true,minHopPriceX36);
            } else {
                inputs[0]=abi.encode(msg.sender,amountIn,minOut,path,true);
            }
            IScopedUniversalRouter(router).execute(hex"00",inputs,deadline);
            IScopedPermit2(permit2).approve(tokenIn,router,0,0);
            input.forceApprove(permit2,0);
        } else if(profile==Profile.Aerodrome) {
            (bool stable,)=abi.decode(route,(bool,uint256));
            if(factory.codehash!=factoryCodeHash) revert InvalidRoute();
            IScopedAerodromeRouter.Route[] memory routes=new IScopedAerodromeRouter.Route[](1);
            routes[0]=IScopedAerodromeRouter.Route(tokenIn,tokenOut,stable,factory);
            input.forceApprove(router,amountIn);
            IScopedAerodromeRouter(router).swapExactTokensForTokens(amountIn,minOut,routes,msg.sender,deadline);
            input.forceApprove(router,0);
        } else {
            (int128 i,int128 j,)=abi.decode(route,(int128,int128,uint256));
            if(i<0 || j<0 || i==j || i>7 || j>7 || IScopedCurvePool(router).coins(uint256(uint128(i)))!=tokenIn || IScopedCurvePool(router).coins(uint256(uint128(j)))!=tokenOut) revert InvalidRoute();
            input.forceApprove(router,amountIn);
            IScopedCurvePool(router).exchange(i,j,amountIn,minOut,msg.sender);
            input.forceApprove(router,0);
        }
        if(input.balanceOf(address(this))!=inputBefore || IERC20(tokenOut).balanceOf(msg.sender)<outputBefore+minOut) revert InvalidRoute();
    }
}
