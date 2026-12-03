// Internal stdin/stdout worker only. Parent transport supplies a pinned read-only
// release FD and enforces current root/workload authorization throughout execution.
import {readFileSync,fstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyV3DeploymentWorkerRequest} from './deployment-worker-v3.mjs';
import {publicDeploymentDigest,snapshotPublicDeploymentInput} from './deployment-proof-v3.mjs';
try{
 if(process.argv.length!==4||process.argv[2]!=='--release-fd'||!/^\d+$/.test(process.argv[3]))throw Error();
 const fd=Number(process.argv[3]),info=fstatSync(fd);if(!info.isFile()||info.size>2000000)throw Error();
 const rawRelease=readFileSync(fd);if(rawRelease.length>2000000)throw Error();
 const release=JSON.parse(rawRelease.toString('ascii'));
 let size=0;const chunks=[];
 for await(const chunk of process.stdin){size+=chunk.length;if(size>600000)throw Error();chunks.push(chunk);}
 const input=Buffer.concat(chunks);
 const request=snapshotPublicDeploymentInput(JSON.parse(input.toString('ascii')),600000);
 // Parent emits canonical ASCII JSON. Reject duplicates, trailing bytes, encodings
 // and alternative representations rather than interpreting ambiguous messages.
 if(publicDeploymentDigest(request)!==createHash('sha256').update(input).digest('hex'))throw Error();
 const result=await verifyV3DeploymentWorkerRequest({release,request,authorize:async()=>true});
 const output=JSON.stringify(result);if(Buffer.byteLength(output)>16384)throw Error();
 process.stdout.write(output);
}catch{process.exitCode=1;}
