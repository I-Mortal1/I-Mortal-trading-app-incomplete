// Public envelope only. The protected host owns credential storage and attestation.
import {digest} from './storage.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';
import {isCex} from './cex-broker-authorization.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';

const snapshot = value => snapshotAgentEnvelope({message: value}).message;
const identity = value => typeof value === 'string' && /^[-A-Za-z0-9_:.]{1,160}$/.exec(value)?.[0] === value;
const reference = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value) && /[^0]/.test(value);
const deny = () => { throw Error('PROTECTED_CEX_BINDING_REQUIRED'); };

export function prepareCexBinding(input) {
 const fields = ['requestId', 'accountId', 'agentId', 'ownerDeviceId', 'sessionId', 'exchangeId',
  'network', 'executionRef', 'permissionCommandDigest', 'permissionCheckedAt', 'permissionExpiresAt'];
 try {
  const value = snapshot(input);
  if (Object.keys(value).length !== fields.length || !fields.every(key => Object.hasOwn(value, key))
      || !fields.slice(0, 6).every(key => identity(value[key])) || !isCex(value.exchangeId)
      || value.network !== 'Exchange account'
      || !reference(value.executionRef) || !reference(value.permissionCommandDigest)
      || !Number.isSafeInteger(value.permissionCheckedAt)
      || !Number.isSafeInteger(value.permissionExpiresAt) || value.permissionCheckedAt < 0
      || value.permissionExpiresAt <= value.permissionCheckedAt
      || value.permissionExpiresAt - value.permissionCheckedAt > 120000) deny();
  return Object.freeze({protocol: 'imortal-cex-binding-commit-v1', ...value});
 } catch {
  deny();
 }
}

export function projectCexBindingReceipt(command, response, now) {
 try {
  const {protocol, ...input} = snapshot(command);
  if (protocol !== 'imortal-cex-binding-commit-v1') deny();
  const expected = prepareCexBinding(input);
  const value = snapshot(response);
  if (Object.keys(value).length !== 4 || value.protocol !== 'imortal-cex-binding-commit-result-v1'
      || value.commandDigest !== digest(expected) || !reference(value.credentialRef)
      || !reference(value.bindingHash) || !Number.isSafeInteger(now) || now < 0
      || now < expected.permissionCheckedAt || now >= expected.permissionExpiresAt) deny();
  return Object.freeze({credentialRef: value.credentialRef, bindingHash: value.bindingHash});
 } catch {
  deny();
 }
}

export function requireMatchingCexPermissionEvidence(command, evidence, now) {
 try {
  const {protocol, ...input} = snapshot(command);
  if (protocol !== 'imortal-cex-binding-commit-v1') deny();
  const expected = prepareCexBinding(input);
  const proof = snapshot(evidence);
  const scope = ['accountId', 'agentId', 'ownerDeviceId', 'sessionId', 'exchangeId', 'network', 'executionRef'];
  if (Object.keys(proof).length !== scope.length + 7
      || proof.protocol !== 'imortal-cex-permission-evidence-v1'
      || !scope.every(key => proof[key] === expected[key])
      || proof.commandDigest !== expected.permissionCommandDigest
      || proof.checkedAt !== expected.permissionCheckedAt || proof.expiresAt !== expected.permissionExpiresAt
      || !reference(proof.credentialRef) || !reference(proof.bindingHash)
      || proof.verified !== true || !Number.isSafeInteger(now)
      || now < proof.checkedAt || now >= proof.expiresAt) deny();
  return proof;
 } catch {
  deny();
 }
}

export class ProtectedCexBindingCommit {
 #lookup;
 #authorize;
 #commit;
 #clock;

 constructor({lookupPermissionEvidence, authorizeBinding, consumeAndStoreBinding, clock}) {
  if (![lookupPermissionEvidence, authorizeBinding, consumeAndStoreBinding, clock]
      .every(port => typeof port === 'function')) deny();
  this.#lookup = lookupPermissionEvidence;
  this.#authorize = authorizeBinding;
  this.#commit = consumeAndStoreBinding;
  this.#clock = clock;
 }

 async commitCexBinding(input) {
  requireAcceptedExchangeEgress();
  try {
   const {protocol, ...fields} = snapshot(input);
   if (protocol !== 'imortal-cex-binding-commit-v1') deny();
   const command = prepareCexBinding(fields);
   let last = -1;
   const current = async (checkPhase = () => {}) => {
    checkPhase();
    if (await this.#authorize(command) !== true) deny();
    checkPhase();
    const now = this.#clock();
    checkPhase();
    if (!Number.isSafeInteger(now) || now < last || now < command.permissionCheckedAt
        || now >= command.permissionExpiresAt) deny();
    last = now;
    return true;
   };
   const inPhase = async run => {
    let active = true;
    const checkPhase = () => { if (!active) deny(); };
    const authorize = () => current(checkPhase);
    try { return await run(authorize); }
    finally { active = false; }
   };
   await current();
   const evidence = snapshot(await inPhase(authorize => this.#lookup(command, Object.freeze({authorize}))));
   await current();
   requireMatchingCexPermissionEvidence(command, evidence, last);
   // The protected store must consume the evidence and write the binding in one
   // durable transaction. The reference is never supplied by the app or agent.
   const receipt = snapshot(await inPhase(authorize => this.#commit(Object.freeze({command, evidence, authorize}))));
   await current();
   const binding = projectCexBindingReceipt(command, receipt, last);
   if (binding.credentialRef !== evidence.credentialRef || binding.bindingHash !== evidence.bindingHash) deny();
   return receipt;
  } catch {
   deny();
  }
 }
}
