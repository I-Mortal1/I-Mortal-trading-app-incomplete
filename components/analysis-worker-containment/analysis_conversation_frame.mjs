import {types} from 'node:util';
import {
  inspectModelContentWithExpiry,
  pinModelCaller,
} from '../local-trading-agent/src/model-content-inspection.mjs';

const inspectionFields = ['account_id', 'session_id', 'subject', 'message', 'exchange_expiry'];
const inspectionWireLimit = 32768;
const inspectionWireDecoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const wireBuffer = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'buffer').get;
const wireOffset = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'byteOffset').get;
const wireLength = Object.getOwnPropertyDescriptor(typedArrayPrototype, 'byteLength').get;

function inspectionBytes(wire, limit) {
  if (types.isProxy(wire) || !types.isUint8Array(wire)) {
    throw Error();
  }
  const buffer = wireBuffer.call(wire);
  const length = wireLength.call(wire);
  if (types.isSharedArrayBuffer(buffer) || length === 0 || length > limit) {
    throw Error();
  }
  return new Uint8Array(buffer, wireOffset.call(wire), length);
}

const packetHeaderSize = 28;
const decisionWireLimit = 1024;

// The transport verifies the sender before passing an owned packet here.
export async function inspectAnalysisConversationPacket(inspectConnection, caller, packet) {
  let nonce, wire;
  try {
    const bytes = Buffer.from(inspectionBytes(packet, packetHeaderSize + inspectionWireLimit));
    if (bytes.length <= packetHeaderSize || !bytes.subarray(0, 8).equals(Buffer.from('IMAINQ01'))
        || bytes.readUInt32BE(24) !== bytes.length - packetHeaderSize) {
      throw Error();
    }
    nonce = bytes.subarray(8, 24);
    if (nonce.every(byte => byte === 0)) {
      throw Error();
    }
    wire = bytes.subarray(packetHeaderSize);
  } catch {
    throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
  }
  const decision = await inspectAnalysisConversationWire(inspectConnection, caller, wire);
  if (decision.length === 0 || decision.length > decisionWireLimit) {
    throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
  }
  const header = Buffer.alloc(packetHeaderSize);
  header.write('IMAINR01');
  nonce.copy(header, 8);
  header.writeUInt32BE(decision.length, 24);
  return Buffer.concat([header, decision]);
}

// Only the broker transport may call this after authenticating the sender.
// Require the wire to match the closed record's canonical encoding, so a
// duplicate field or alternate spelling cannot survive JSON.parse silently.
export async function inspectAnalysisConversationWire(inspectConnection, caller, wire) {
  let record;
  try {
    const bytes = inspectionBytes(wire, inspectionWireLimit);
    const text = inspectionWireDecoder.decode(bytes);
    const decoded = JSON.parse(text);
    if (decoded === null || typeof decoded !== 'object' || Array.isArray(decoded)
        || Object.keys(decoded).length !== inspectionFields.length) {
      throw Error();
    }
    record = Object.create(null);
    for (const field of inspectionFields) {
      if (!Object.hasOwn(decoded, field) || (field === 'exchange_expiry'
        ? !Number.isSafeInteger(decoded[field]) : typeof decoded[field] !== 'string')) {
        throw Error();
      }
      record[field] = decoded[field];
    }
    if (JSON.stringify(record) !== text) {
      throw Error();
    }
  } catch {
    throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
  }
  return inspectAnalysisConversationRecord(inspectConnection, caller, record);
}

// The authenticated bridge must decode and validate its wire record before
// calling this entry point. Reject active JavaScript objects at this boundary.
export async function inspectAnalysisConversationRecord(inspectConnection, caller, record) {
  if (!record || typeof record !== 'object' || types.isProxy(record)
      || ![Object.prototype, null].includes(Object.getPrototypeOf(record))
      || Reflect.ownKeys(record).length !== inspectionFields.length) {
    throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
  }
  const values = inspectionFields.map(field => {
    const descriptor = Object.getOwnPropertyDescriptor(record, field);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
    }
    return descriptor.value;
  });
  return inspectAnalysisConversationReply(inspectConnection, caller, ...values);
}

// The admitted broker supplies exchange fields from its authenticated Python
// channel. This adapter does not accept requests directly from the worker.
export async function inspectAnalysisConversationReply(
  inspectConnection, caller, accountId, sessionId, subject, message, exchangeExpiry,
) {
  try {
    const identity = pinModelCaller(caller);
    if (identity.subject.accountId !== accountId || identity.subject.sessionId !== sessionId
        || typeof subject !== 'string' || !/^[0-9a-f]{64}$/.test(subject)
        || typeof message !== 'string' || message.length > 32768 || !message.trim()
        || !Number.isSafeInteger(exchangeExpiry) || exchangeExpiry <= 0) {
      throw Error();
    }
    const started = Date.now();
    if (!Number.isSafeInteger(started) || started < 0 || started >= exchangeExpiry) {
      throw Error();
    }
    const expiry = await inspectModelContentWithExpiry(
      inspectConnection, caller, 'model', {subject, message},
    );
    identity.current();
    const expiresMs = Math.min(expiry, exchangeExpiry);
    const finished = Date.now();
    if (!Number.isSafeInteger(finished) || finished < started || finished >= expiresMs) {
      throw Error();
    }
    return Buffer.from(JSON.stringify({
      protocol: 'imortal-analysis-inspection-decision-v1',
      subject,
      accepted: true,
      expires_ms: expiresMs,
    }), 'utf8');
  } catch {
    throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
  }
}
