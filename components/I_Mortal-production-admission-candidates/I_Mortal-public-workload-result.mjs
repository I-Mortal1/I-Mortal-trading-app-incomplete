// I_Mortal unselected public codec; no authentication, transport or authority.
// Load only in a trusted realm. No protection against a compromised JS runtime.
const apply = Reflect.apply;
const lengthGetter = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get;
const resizableGetter = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'resizable')?.get;
const decode = TextDecoder.prototype.decode;
const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const parse = JSON.parse;
const freeze = Object.freeze;
const create = Object.create;
const owns = Object.hasOwn;
const Bytes = Uint8Array;
const token = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const whitespace = /[ \t\r\n]*/y;
const reasons = freeze({
  unavailable: freeze(['not_admitted', 'unsupported', 'expired', 'revoked']),
  retired: freeze(['completed', 'cancelled']),
  retirement_uncertain: freeze(['cleanup_unconfirmed']),
});
function denied() {
  throw new Error('I_Mortal_PUBLIC_WORKLOAD_RESULT_INVALID');
}
export function parsePublicWorkloadResult(wire, expectedRequestId) {
  if (typeof expectedRequestId !== 'string' || !/^[a-f0-9]{32}$/.test(expectedRequestId)
      || expectedRequestId.length !== 32) denied();
  try {
    // Intrinsic brand checks reject proxies, shared buffers and arbitrary input
    // objects before property access, iteration, coercion or user callbacks.
    const size = apply(lengthGetter, wire, []);
    if (size < 1 || size > 512 || (resizableGetter && apply(resizableGetter, wire, []))) denied();
    const snapshot = new Bytes(new Bytes(wire));
    const text = apply(decode, decoder, [snapshot]);
    let position = 0;
    const skip = () => { whitespace.lastIndex = position; whitespace.exec(text); position = whitespace.lastIndex; };
    const string = () => {
      token.lastIndex = position;
      const match = token.exec(text);
      if (!match) denied();
      position = token.lastIndex;
      return parse(match[0]);
    };
    skip();
    if (text[position++] !== '{') denied();
    skip();
    const result = create(null);
    let count = 0;
    if (text[position] !== '}') {
      while (true) {
        const name = string();
        if (owns(result, name) || !['protocol', 'request_id', 'state', 'reason'].includes(name)) denied();
        skip();
        if (text[position++] !== ':') denied();
        skip();
        result[name] = string();
        if (++count > 4) denied();
        skip();
        if (text[position] !== ',') break;
        position++;
        skip();
      }
    }
    if (text[position++] !== '}') denied();
    skip();
    if (position !== text.length || count !== 4
        || result.protocol !== 'I_Mortal.public-workload-result.v1'
        || result.request_id !== expectedRequestId
        || !owns(reasons, result.state)
        || !reasons[result.state].includes(result.reason)) denied();
    return freeze(result);
  } catch {
    denied();
  }
}
