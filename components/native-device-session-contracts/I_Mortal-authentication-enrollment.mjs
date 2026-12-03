// I_Mortal public enrollment syntax, NOT attestation, authorization or key custody.
// No network, file, environment, credential, private key or signing interfaces.
const fields = Object.freeze(['account','authentication_fingerprint','authority_epoch',
  'device','key_version','original_fingerprint','protocol','public_spki','role',
  'scope','tenant']);
const id = /^[A-Za-z0-9_-]{1,64}$/;
const digest = /^[a-f0-9]{64}$/;
const byteLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
const typedArrayName = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),Symbol.toStringTag).get;
const setBytes = Uint8Array.prototype.set;
const fail = () => { throw new Error('AUTHENTICATION_ENROLLMENT_INVALID'); };
const canonical = value => JSON.stringify(Object.fromEntries(fields.map(key => [key,value[key]])));

// Wire must be bounded canonical UTF-8 JSON: no duplicate/unknown fields, aliases,
// whitespace variants, getters, prototype tricks or attacker-chosen algorithms.
// Returned data is explicitly unverified; no consumer may treat it as enrollment.
export async function parseAuthenticationEnrollmentCandidate(wire) {
  try {
    // Intrinsic brand lookup does not consult Proxy/getPrototypeOf or caller tags.
    if (typedArrayName.call(wire) !== 'Uint8Array') fail();
    const length = byteLength.call(wire);
    if (length < 1 || length > 4096) fail();
    // Intrinsic copy avoids consulting a caller's byteLength/slice properties.
    const snapshot = new Uint8Array(length);
    setBytes.call(snapshot,wire);
    const text = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(snapshot);
    const value = JSON.parse(text);
    if (!value || Array.isArray(value) || typeof value !== 'object' ||
        Object.keys(value).sort().join('|') !== fields.join('|')) fail();
    if (fields.some(key => typeof value[key] !== 'string') || text !== canonical(value)) fail();
    if (value.protocol !== 'imortal-authentication-enrollment-v2' ||
        value.role !== 'account_authentication') fail();
    for (const key of ['tenant','account','device','key_version']) if (!id.test(value[key])) fail();
    if (!/^[1-9][0-9]{0,15}$/.test(value.authority_epoch) ||
        !Number.isSafeInteger(Number(value.authority_epoch))) fail();
    if (!digest.test(value.original_fingerprint) || !digest.test(value.authentication_fingerprint) ||
        value.original_fingerprint === '0'.repeat(64) ||
        value.original_fingerprint === value.authentication_fingerprint) fail();
    if (value.scope !== `treasury/${value.tenant}/${value.account}/account_authentication/${value.device}/${value.key_version}`) fail();
    // Exact DER encoding for an uncompressed P-256 SPKI, not arbitrary ASN.1.
    if (!/^[A-Za-z0-9_-]{122}$/.test(value.public_spki)) fail();
    const spki = Uint8Array.from(atob(value.public_spki.replace(/-/g,'+').replace(/_/g,'/')+'=='),c=>c.charCodeAt(0));
    const encoded = btoa(String.fromCharCode(...spki)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
    if (encoded !== value.public_spki || spki.length !== 91) fail();
    const prefix = '3059301306072a8648ce3d020106082a8648ce3d03010703420004';
    const hex = bytes => Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
    if (hex(spki.subarray(0,27)) !== prefix) fail();
    // Only import/export a PUBLIC verification key; never generate or sign.
    const key = await globalThis.crypto.subtle.importKey('spki',spki,
      {name:'ECDSA',namedCurve:'P-256'},true,['verify']);
    if (hex(new Uint8Array(await globalThis.crypto.subtle.exportKey('spki',key))) !== hex(spki) ||
        hex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256',spki))) !== value.authentication_fingerprint) fail();
    return Object.freeze({kind:'unverified-authentication-enrollment-candidate',record:Object.freeze(value)});
  } catch { fail(); }
}
