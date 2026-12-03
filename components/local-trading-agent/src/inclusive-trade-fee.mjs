// Fee arithmetic only. No signing, token approvals, transfers or activation.
// Inputs must come from independently verified token metadata and a protected
// relayer quote. This function does NOT authenticate those inputs or a fill.
export const tradeFeeAmount = '0.05';
export const tradeFeeAsset = Object.freeze({symbol:'USDC',chainId:8453,address:'0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',decimals:6});
export function allocateInclusiveTradeFee({tokenDecimals,gasReimbursementUnits,providerFeeUnits='0'}) {
 if(!Number.isInteger(tokenDecimals)||tokenDecimals<2||tokenDecimals>18)throw Error('VERIFIED_FEE_TOKEN_DECIMALS_REQUIRED');
 const units=v=>{if(typeof v!=='string'||!/^(0|[1-9][0-9]{0,77})$/.test(v))throw Error('INVALID_FEE_UNITS');return BigInt(v);};
 const gross=5n*10n**BigInt(tokenDecimals-2),gas=units(gasReimbursementUnits),provider=units(providerFeeUnits);
 if(gas+provider>=gross)throw Error('FEE_COLLECTION_DEFERRED_COST_EXCEEDS_BUDGET');
 return Object.freeze({amount:tradeFeeAmount,grossUnits:gross.toString(),gasReimbursementUnits:gas.toString(),providerFeeUnits:provider.toString(),treasuryUnits:(gross-gas-provider).toString(),additionalUserGasDebitUnits:'0'});
}
