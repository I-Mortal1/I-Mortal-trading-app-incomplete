// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
interface ISharedCustodySwap {function swap(address,address,uint256,uint256,bytes calldata) external;}
/// @notice New, non-upgradeable profile. No existing V3 wallet is changed.
/// All withdrawals and agent grants require both independent account keys.
/// Recovery additionally requires an independent protected witness; a co-owner
/// alone must never be able to recreate the other account's signing authority.
contract SharedCustodyWalletV1 is EIP712, ReentrancyGuard {
 using SafeERC20 for IERC20;
 struct Key {bytes32 x;bytes32 y;}
 struct AgentGrant {address adapter;bytes32 codeHash;address tokenIn;address tokenOut;uint128 perTrade;uint128 budget;uint128 spent;uint64 validUntil;uint256 minimumRateX18;uint256 epoch;}
 struct Recovery {bytes32 id;uint8 target;Key replacement;uint64 readyAt;uint64 expiresAt;}
 Key[2] public owners;
 bytes32[2] public accountRefs;
 Key public recoveryWitness;
 address public immutable gateway;
 uint64 public immutable recoveryDelay;
 uint64 public immutable recoveryWindow;
 bytes32 public immutable policyDigest;
 uint256 public nonce;
 uint256 public epoch=1;
 bool public frozen;
 Recovery public pendingRecovery;
 mapping(bytes32=>AgentGrant) public grants;
 mapping(bytes32=>bool) public usedOwnerKeys;
 bytes32 private constant WITHDRAW=keccak256("SharedWithdrawal(address token,address recipient,uint256 amount,uint256 epoch,uint256 nonce,uint256 deadline)");
 bytes32 private constant GRANT=keccak256("SharedAgentGrant(bytes32 id,address adapter,bytes32 codeHash,address tokenIn,address tokenOut,uint128 perTrade,uint128 budget,uint64 validUntil,uint256 minimumRateX18,uint256 epoch,uint256 nonce,uint256 deadline)");
 bytes32 private constant CONTROL=keccak256("SharedControl(bytes32 action,bytes32 id,uint256 epoch,uint256 nonce,uint256 deadline)");
 bytes32 private constant REQUEST=keccak256("SharedRecovery(uint8 target,bytes32 x,bytes32 y,uint256 epoch,uint256 nonce,uint256 deadline,bytes32 policyDigest)");
 bytes32 private constant FINISH=keccak256("FinishSharedRecovery(bytes32 id,uint256 epoch,uint256 nonce,uint256 deadline,bytes32 policyDigest)");
 error Denied();error InvalidPolicy();error TransferFailed();
 event Withdrawn(address indexed token,address indexed recipient,uint256 amount);
 event AgentGranted(bytes32 indexed id);event AgentSwap(bytes32 indexed id,uint256 input,uint256 output);
 event Frozen(bool frozen);event RecoveryRequested(bytes32 indexed id,uint8 indexed target,uint64 readyAt,uint64 expiresAt);
 event OwnerRecovered(bytes32 indexed id,uint8 indexed target,uint256 epoch);
 constructor(Key[2] memory keys,bytes32[2] memory accounts,Key memory witness,address protectedGateway,bytes32 policy,uint64 delaySeconds,uint64 windowSeconds) EIP712("I-Mortal Shared Custody Wallet","1") {
  if(protectedGateway.code.length==0||policy==bytes32(0)||accounts[0]==bytes32(0)||accounts[1]==bytes32(0)||accounts[0]==accounts[1]||delaySeconds<1 days||delaySeconds>7 days||windowSeconds<1 days||windowSeconds>7 days)revert InvalidPolicy();
  if(!_valid(keys[0])||!_valid(keys[1])||!_valid(witness)||_same(keys[0],keys[1])||_same(keys[0],witness)||_same(keys[1],witness))revert InvalidPolicy();
  usedOwnerKeys[keccak256(abi.encode(keys[0].x,keys[0].y))]=true;usedOwnerKeys[keccak256(abi.encode(keys[1].x,keys[1].y))]=true;
  owners=keys;accountRefs=accounts;recoveryWitness=witness;gateway=protectedGateway;policyDigest=policy;recoveryDelay=delaySeconds;recoveryWindow=windowSeconds;
 }
 receive()external payable{}
 modifier boundary(){if(msg.sender!=gateway)revert Denied();_;}
 function _valid(Key memory k)private pure returns(bool){return P256.isValidPublicKey(k.x,k.y);}
 function _same(Key memory a,Key memory b)private pure returns(bool){return a.x==b.x&&a.y==b.y;}
 function _review(uint256 deadline)private view{if(deadline<=block.timestamp||deadline>block.timestamp+60 seconds)revert Denied();}
 function _check(bytes32 h,Key memory k,bytes calldata sig)private view{if(sig.length!=64)revert Denied();bytes32 r;bytes32 s;assembly("memory-safe"){r:=calldataload(sig.offset) s:=calldataload(add(sig.offset,32))}if(!P256.verifySolidity(sha256(abi.encodePacked(_hashTypedDataV4(h))),r,s,k.x,k.y))revert Denied();}
 function _both(bytes32 h,bytes calldata a,bytes calldata b)private view{_check(h,owners[0],a);_check(h,owners[1],b);}
 /// @notice Native coin uses token=address(0). Deposits never require a signature.
 function withdraw(address token,address recipient,uint256 amount,uint256 deadline,bytes calldata a,bytes calldata b)external boundary nonReentrant{
  if(frozen||recipient==address(0)||recipient==address(this)||amount==0||token==address(this))revert InvalidPolicy();_review(deadline);
  _both(keccak256(abi.encode(WITHDRAW,token,recipient,amount,epoch,nonce,deadline)),a,b);nonce++;
  if(token==address(0)){(bool ok,)=recipient.call{value:amount}("");if(!ok)revert TransferFailed();}else{if(token.code.length==0)revert InvalidPolicy();IERC20(token).safeTransfer(recipient,amount);}emit Withdrawn(token,recipient,amount);
 }
 /// @notice Both approve bounded trading once; the attested gateway may then
 /// execute permitted swaps for either account's agent, never arbitrary calls.
 function grantAgent(bytes32 id,AgentGrant calldata p,uint256 deadline,bytes calldata a,bytes calldata b)external boundary nonReentrant{
  if(frozen||id==bytes32(0)||grants[id].adapter!=address(0)||p.adapter==address(this)||p.adapter.code.length==0||p.adapter.codehash!=p.codeHash||p.tokenIn==p.tokenOut||p.tokenIn==address(this)||p.tokenOut==address(this)||p.tokenIn.code.length==0||p.tokenOut.code.length==0||p.perTrade==0||p.budget<p.perTrade||p.spent!=0||p.epoch!=epoch||p.validUntil<=block.timestamp||p.validUntil>block.timestamp+186 days||p.minimumRateX18==0)revert InvalidPolicy();_review(deadline);
  _both(keccak256(abi.encode(GRANT,id,p.adapter,p.codeHash,p.tokenIn,p.tokenOut,p.perTrade,p.budget,p.validUntil,p.minimumRateX18,epoch,nonce,deadline)),a,b);nonce++;grants[id]=p;emit AgentGranted(id);
 }
 function executeAgentSwap(bytes32 id,uint128 amount,uint256 minOut,bytes calldata route)external boundary nonReentrant{
  AgentGrant storage p=grants[id];if(frozen||p.epoch!=epoch||block.timestamp>=p.validUntil||amount==0||amount>p.perTrade||amount>p.budget-p.spent||p.adapter.codehash!=p.codeHash)revert Denied();
  if(minOut<Math.mulDiv(amount,p.minimumRateX18,1e18,Math.Rounding.Ceil))revert InvalidPolicy();IERC20 input=IERC20(p.tokenIn);IERC20 output=IERC20(p.tokenOut);uint256 beforeIn=input.balanceOf(address(this));uint256 beforeOut=output.balanceOf(address(this));p.spent+=amount;
  input.forceApprove(p.adapter,amount);ISharedCustodySwap(p.adapter).swap(p.tokenIn,p.tokenOut,amount,minOut,route);input.forceApprove(p.adapter,0);
  uint256 afterIn=input.balanceOf(address(this));uint256 afterOut=output.balanceOf(address(this));if(beforeIn<afterIn||beforeIn-afterIn!=amount||afterOut<beforeOut||afterOut-beforeOut<minOut)revert TransferFailed();emit AgentSwap(id,amount,afterOut-beforeOut);
 }
 function setFrozen(bool value,uint256 deadline,bytes calldata a,bytes calldata b)external boundary nonReentrant{
  if(!value&&pendingRecovery.id!=bytes32(0))revert InvalidPolicy();_review(deadline);_both(keccak256(abi.encode(CONTROL,value?keccak256("FREEZE"):keccak256("UNFREEZE"),bytes32(0),epoch,nonce,deadline)),a,b);nonce++;frozen=value;if(value)epoch++;emit Frozen(value);
 }
 /// @notice Either party may immediately halt spending/agents; unfreezing is 2/2.
 function emergencyFreeze(uint8 owner,uint256 deadline,bytes calldata sig)external boundary nonReentrant{
  if(owner>1)revert InvalidPolicy();_review(deadline);_check(keccak256(abi.encode(CONTROL,keccak256("EMERGENCY_FREEZE"),bytes32(uint256(owner)),epoch,nonce,deadline)),owners[owner],sig);nonce++;epoch++;frozen=true;emit Frozen(true);
 }
 function revokeAgents(uint8 owner,uint256 deadline,bytes calldata sig)external boundary nonReentrant{
  if(owner>1)revert InvalidPolicy();_review(deadline);_check(keccak256(abi.encode(CONTROL,keccak256("REVOKE_AGENTS"),bytes32(uint256(owner)),epoch,nonce,deadline)),owners[owner],sig);nonce++;epoch++;
 }
 /// @dev Independent witness must verify recovery of the affected account on a
 /// separate attested device, not controlled by the assisting co-owner. Email
 /// belonging to the helper alone is insufficient independent recovery proof.
 function requestRecovery(uint8 target,Key calldata replacement,uint256 deadline,bytes calldata helper,bytes calldata fresh,bytes calldata witness)external boundary nonReentrant{
  if(target>1||!_valid(replacement)||usedOwnerKeys[keccak256(abi.encode(replacement.x,replacement.y))]||_same(replacement,owners[0])||_same(replacement,owners[1])||_same(replacement,recoveryWitness)||(pendingRecovery.id!=bytes32(0)&&block.timestamp<pendingRecovery.expiresAt))revert InvalidPolicy();_review(deadline);
  bytes32 h=keccak256(abi.encode(REQUEST,target,replacement.x,replacement.y,epoch,nonce,deadline,policyDigest));_check(h,owners[1-target],helper);_check(h,replacement,fresh);_check(h,recoveryWitness,witness);
  if(block.timestamp>type(uint64).max-uint256(recoveryDelay)-uint256(recoveryWindow))revert InvalidPolicy();uint64 ready=uint64(block.timestamp)+recoveryDelay;uint64 expiry=ready+recoveryWindow;bytes32 id=_hashTypedDataV4(h);
  usedOwnerKeys[keccak256(abi.encode(replacement.x,replacement.y))]=true;pendingRecovery=Recovery(id,target,replacement,ready,expiry);nonce++;epoch++;frozen=true;emit Frozen(true);emit RecoveryRequested(id,target,ready,expiry);
 }
 function finalizeRecovery(uint256 deadline,bytes calldata helper,bytes calldata fresh,bytes calldata witness)external boundary nonReentrant{
  Recovery memory r=pendingRecovery;if(r.id==bytes32(0)||block.timestamp<r.readyAt||block.timestamp>=r.expiresAt)revert InvalidPolicy();_review(deadline);bytes32 h=keccak256(abi.encode(FINISH,r.id,epoch,nonce,deadline,policyDigest));_check(h,owners[1-r.target],helper);_check(h,r.replacement,fresh);_check(h,recoveryWitness,witness);
  owners[r.target]=r.replacement;nonce++;epoch++;delete pendingRecovery;emit OwnerRecovered(r.id,r.target,epoch); // Remains frozen; both approve unlock.
 }
 function cancelRecovery(uint8 owner,uint256 deadline,bytes calldata sig)external boundary nonReentrant{
  if(owner>1||pendingRecovery.id==bytes32(0))revert InvalidPolicy();_review(deadline);_check(keccak256(abi.encode(CONTROL,keccak256("CANCEL_RECOVERY"),pendingRecovery.id,epoch,nonce,deadline)),owners[owner],sig);nonce++;epoch++;delete pendingRecovery; // Remains frozen.
 }
}
