// I_Mortal construction metadata only; never independent runtime admission.
export function requireProtectedBrokerBuildRole(runtimeRole){
 if(runtimeRole!=='protected-broker')throw Error('PROTECTED_BROKER_BUILD_ROLE_REQUIRED');
}
export const protectedBrokerBuildClassification=Object.freeze({
 runtimeRole:'protected-broker',agentOrModelMountAllowed:false,
 operativePolicyExclusionVerified:false,independentRuntimeAdmissionAccepted:false
});
