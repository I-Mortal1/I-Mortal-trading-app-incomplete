import {secp256k1} from '@noble/curves/secp256k1';
import {ed25519} from '@noble/curves/ed25519';
import {sha256} from '@noble/hashes/sha256';
import {ripemd160} from '@noble/hashes/ripemd160';
import {keccak_256} from '@noble/hashes/sha3';
import {base58,bech32} from '@scure/base';
const bytes=(value,size)=>{if(!(value instanceof Uint8Array)||value.length!==size)throw Error('INVALID_WALLET_PUBLIC_KEY');return Uint8Array.from(value);};
export function ethereumAddress(publicKey){
 const raw=bytes(publicKey,33),point=secp256k1.ProjectivePoint.fromHex(raw);point.assertValidity();
 const lower=Buffer.from(keccak_256(point.toRawBytes(false).slice(1)).slice(-20)).toString('hex');
 const checksum=Buffer.from(keccak_256(new TextEncoder().encode(lower))).toString('hex');
 return '0x'+[...lower].map((char,i)=>parseInt(checksum[i],16)>=8?char.toUpperCase():char).join('');
}
export function bitcoinAddress(publicKey,network){
 const raw=bytes(publicKey,33);secp256k1.ProjectivePoint.fromHex(raw).assertValidity();
 const hrp={mainnet:'bc',testnet:'tb',regtest:'bcrt'}[network];if(!hrp)throw Error('UNSUPPORTED_WALLET_NETWORK');
 return bech32.encode(hrp,[0,...bech32.toWords(ripemd160(sha256(raw)))]);
}
export function solanaAddress(publicKey){
 const raw=bytes(publicKey,32),point=ed25519.ExtendedPoint.fromHex(raw);point.assertValidity();
 if(point.isSmallOrder()||!point.isTorsionFree()||Buffer.compare(Buffer.from(point.toRawBytes()),Buffer.from(raw))!==0)throw Error('INVALID_WALLET_PUBLIC_KEY');
 return base58.encode(raw);
}
export function publicAddresses(keys,networkSet){
 if(!['mainnet','testnet'].includes(networkSet))throw Error('UNSUPPORTED_WALLET_NETWORK');
 // Three independent keys; no seed, private scalar or shared mnemonic is accepted.
 return Object.freeze({ethereum:ethereumAddress(keys.ethereum),solana:solanaAddress(keys.solana),bitcoin:bitcoinAddress(keys.bitcoin,networkSet)});
}
