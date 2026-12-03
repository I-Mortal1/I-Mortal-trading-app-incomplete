// SOFTWARE-only native inspection port. Never production provenance or a TEE.
import {createHash} from 'node:crypto';
export const softwareInspection=async encoded=>({protocol:JSON.parse(encoded).protocol,
 packetDigest:createHash('sha256').update(encoded).digest('hex'),
 accepted:true,expiresAt:Date.now()+10000});
