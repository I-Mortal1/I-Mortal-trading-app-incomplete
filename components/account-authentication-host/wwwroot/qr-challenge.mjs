// Public transport projection of UserDeviceEnrollmentChallengeData.
// Shape validation never authenticates a challenge, a key or an account.
import {publicDataJson} from './device-operation-guard.mjs';
const fields = ['protocolVersion', 'challengeId', 'accountId', 'requestingDeviceId',
  'requestingDevicePublicKeyDigest', 'challengeNonce', 'intendedOperation', 'createdAtUtc', 'expiresAtUtc'];
export function parseChallenge(text, now = Date.now()) {
  if (typeof text !== 'string' || new TextEncoder().encode(text).length > 2048) throw new Error('Request is too large.');
  let data;
  try { data = JSON.parse(text); } catch { throw new Error('This is not an I-Mortal device request.'); }
  const keys = [...text.matchAll(/"((?:\\.|[^"\\])*)"\s*:/g)].map(match => JSON.parse(`"${match[1]}"`));
  if (keys.length !== fields.length || new Set(keys).size !== fields.length)
    throw new Error('Ambiguous or duplicate fields in device request.');
  if (!data || Array.isArray(data) || typeof data !== 'object' || Object.keys(data).length !== fields.length ||
      fields.some(field => !Object.hasOwn(data, field))) throw new Error('Unexpected fields in device request.');
  if (data.protocolVersion !== '1' || data.intendedOperation !== 'USER_DEVICE_ENROLLMENT')
    throw new Error('Unsupported device enrollment protocol.');
  for (const field of ['challengeId', 'accountId', 'requestingDeviceId'])
    if (typeof data[field] !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(data[field])) throw new Error('Invalid request binding.');
  for (const field of ['requestingDevicePublicKeyDigest', 'challengeNonce']) {
    if (typeof data[field] !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(data[field]) ||
        btoa(atob(data[field])) !== data[field] || atob(data[field]).length !== 32) throw new Error('Invalid public challenge data.');
  }
  for (const field of ['createdAtUtc', 'expiresAtUtc'])
    if (typeof data[field] !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$/.test(data[field]))
      throw new Error('Invalid UTC timestamp.');
  const created = Date.parse(data.createdAtUtc), expires = Date.parse(data.expiresAtUtc);
  if (Number.isFinite(created) && new Date(created).toISOString().slice(0, 19) !== data.createdAtUtc.slice(0, 19) ||
      Number.isFinite(expires) && new Date(expires).toISOString().slice(0, 19) !== data.expiresAtUtc.slice(0, 19))
    throw new Error('Invalid calendar timestamp.');
  if (!Number.isFinite(created) || !Number.isFinite(expires) || created > now + 30000 ||
      expires <= now || expires <= created || expires - created > 300000) throw new Error('Device request has expired or has an invalid lifetime.');
  return Object.freeze(Object.fromEntries(fields.map(field => [field, data[field]])));
}

export function snapshotChallenge(value, now = Date.now()) {
  return parseChallenge(publicDataJson(value, fields), now);
}
export function serializeChallenge(value, now = Date.now()) {
  return publicDataJson(snapshotChallenge(value, now), fields);
}

export function drawChallenge(canvas, challenge, encoder) {
  const text = serializeChallenge(challenge);
  if (typeof encoder !== 'function') throw new Error('QR display is unavailable.');
  const qr = encoder(0, 'M');
  qr.addData(text, 'Byte'); qr.make();
  const count = qr.getModuleCount(), scale = 6, quiet = 4;
  canvas.width = canvas.height = (count + quiet * 2) * scale;
  const context = canvas.getContext('2d');
  context.fillStyle = '#fff'; context.fillRect(0, 0, canvas.width, canvas.height);
  context.fillStyle = '#000';
  for (let row = 0; row < count; row++) for (let column = 0; column < count; column++)
    if (qr.isDark(row, column)) context.fillRect((column + quiet) * scale, (row + quiet) * scale, scale, scale);
}
