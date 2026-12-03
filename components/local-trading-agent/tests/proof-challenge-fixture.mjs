// I_Mortal PUBLIC shape fixture only: no signer, real identity or authority.
export function publicTradingProofMessage(overrides={}){
 const challenge={version:1,accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionHash:'a'.repeat(64),keyFingerprint:'b'.repeat(64),nonce:Buffer.alloc(32,7).toString('base64url'),issuedAt:1000,expiresAt:61000,...overrides};
 return Buffer.from('I-MORTAL:TRADING-DEVICE-ENROLLMENT:V1\n'+JSON.stringify(Object.fromEntries(Object.entries(challenge).sort(([a],[b])=>a.localeCompare(b)))));
}
