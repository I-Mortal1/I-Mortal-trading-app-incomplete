// Protected composition only: approved_header comes from independent finality,
// never a client assertion. This worker does not establish consensus/TEE trust.
import {createV3DeploymentProofVerifier,publicDeploymentDigest,snapshotPublicDeploymentInput} from './deployment-proof-v3.mjs';
export async function verifyV3DeploymentWorkerRequest({release,request,authorize}){
 try{
  const original=request;request=snapshotPublicDeploymentInput(request,600000);
  if(!request||Object.getPrototypeOf(request)!==Object.prototype||Object.keys(request).sort().join(',')!==
   ['protocol','configuration','binding','expectedProfile','evidence','proofBundle','approved_header'].sort().join(',')||
   request.protocol!=='imortal-v3-deployment-worker-input-v1'||typeof authorize!=='function')throw Error();
  // Transport must bound/decode JSON before invocation; verifier bounds nested
  // proofs. A second digest rejects mutation of the composition envelope.
  const digest=publicDeploymentDigest(request),anchor={...request.approved_header};
  if(Object.keys(anchor).sort().join(',')!==['chain_id','genesis_hash','header_rlp','block_hash','block_number'].sort().join(','))throw Error();
  const finality={verifyFinalizedHeader:async({authorize:check,...header})=>
   await check()===true&&publicDeploymentDigest(header)===publicDeploymentDigest(anchor)};
  const verifier=createV3DeploymentProofVerifier({release,configuration:request.configuration,finality});
  const result=await verifier.verifyPublicDeployment({binding:request.binding,expectedProfile:request.expectedProfile,
   evidence:request.evidence,proofBundle:request.proofBundle,authorize});
  if(publicDeploymentDigest(snapshotPublicDeploymentInput(original,600000))!==digest||await authorize()!==true)throw Error();
  return Object.freeze({protocol:'imortal-v3-deployment-worker-output-v1',request_digest:digest,...result});
 }catch{throw Error('PROTECTED_V3_DEPLOYMENT_WORKER_DENIED');}
}
