// Legacy owner-key onboarding is retired. Existing-account enrollment belongs
// to the protected native custody service and never collects raw credentials here.
export function createTradingOnboarding(){
 return async()=>{throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');};
}
