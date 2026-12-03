import {Buffer} from 'node:buffer';
import {TextDecoder, types} from 'node:util';

const protocol = 'imortal-analysis-conversation-request-v1';
const responseProtocol = 'imortal-analysis-conversation-response-v1';
const maxPayload = 32768;
const unavailableReasons = new Set(['unsupported', 'expired', 'revoked', 'unavailable']);

function deny() {
  throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
}

function validRequestId(value) {
  return typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
}

function validMessage(value) {
  return typeof value === 'string' && value.length <= maxPayload
    && value.trim().length > 0 && !/[\uD800-\uDFFF]/u.test(value);
}

// The fixed worker entry supplies one complete frame after native EOF.
export function decodeBrokerConversationRequest(frame) {
  try {
    if (types.isProxy(frame) || !Buffer.isBuffer(frame)
        || frame.length < 5 || frame.length > maxPayload + 4
        || frame.readUInt32BE(0) !== frame.length - 4) {
      deny();
    }
    const text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true})
      .decode(frame.subarray(4));
    const value = JSON.parse(text);
    if (!value || typeof value !== 'object'
        || value.protocol !== protocol
        || !validRequestId(value.request_id) || !validMessage(value.message)) {
      deny();
    }
    const canonical = {protocol, request_id: value.request_id, message: value.message};
    // The Python encoder uses this exact order and compact JSON. Comparing the
    // original record rejects duplicate keys, extra fields and re-encoded data.
    if (JSON.stringify(canonical) !== text) {
      deny();
    }
    return Object.freeze(canonical);
  } catch {
    deny();
  }
}

function encodeResponse(requestId, state, field, value) {
  const payload = Buffer.from(JSON.stringify({
    protocol: responseProtocol, request_id: requestId, state, [field]: value,
  }), 'utf8');
  if (payload.length > maxPayload) {
    deny();
  }
  const frame = Buffer.allocUnsafe(payload.length + 4);
  frame.writeUInt32BE(payload.length, 0);
  payload.copy(frame, 4);
  return frame;
}

export function encodeWorkerConversationReply(requestId, message) {
  if (!validRequestId(requestId) || !validMessage(message)) {
    deny();
  }
  return encodeResponse(requestId, 'completed', 'message', message);
}

export function encodeWorkerConversationUnavailable(requestId, reason) {
  if (!validRequestId(requestId) || !unavailableReasons.has(reason)) {
    deny();
  }
  return encodeResponse(requestId, 'unavailable', 'reason', reason);
}
