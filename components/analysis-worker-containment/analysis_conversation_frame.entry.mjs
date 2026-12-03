import {Buffer} from 'node:buffer';
import {stdin, stdout} from 'node:process';
import {
  decodeBrokerConversationRequest,
  encodeWorkerConversationUnavailable,
} from './analysis_conversation_frame.worker.mjs';

// Review-only transport entry. Its external supervisor owns the pipe topology,
// deadline, and process retirement. No request is handled before kernel EOF.
async function readRequest() {
  const limit = 32768 + 4;
  const storage = Buffer.alloc(limit);
  let length = 0;
  let expected = null;
  for await (const chunk of stdin) {
    if (!Buffer.isBuffer(chunk) || chunk.length > limit - length) {
      throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
    }
    chunk.copy(storage, length);
    length += chunk.length;
    if (expected === null && length >= 4) {
      expected = storage.readUInt32BE(0) + 4;
      if (expected <= 4 || expected > limit) {
        throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
      }
    }
    if (expected !== null && length > expected) {
      throw Error('ANALYSIS_CONVERSATION_FRAME_INVALID');
    }
  }
  return decodeBrokerConversationRequest(storage.subarray(0, length));
}

try {
  const request = await readRequest();
  const frame = encodeWorkerConversationUnavailable(request.request_id, 'unavailable');
  await new Promise((resolve, reject) => {
    stdout.write(frame, error => error ? reject(error) : resolve());
  });
} catch {
  process.exitCode = 1;
}
