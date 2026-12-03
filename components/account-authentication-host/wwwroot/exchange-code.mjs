export function classifyExchangeCode(raw) {
  if (typeof raw !== 'string' || raw.length > 8192) return 'unsupported';
  const value = raw.trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(value) || /^ethereum:0x[0-9a-fA-F]{40}(?:@\d+)?$/.test(value)) return 'deposit';
  if (/^wc:[0-9a-fA-F]{64}@2\?/.test(value)) {
    const query = new URLSearchParams(value.slice(value.indexOf('?') + 1));
    if (query.getAll('symKey').length === 1 && /^[0-9a-fA-F]{64}$/.test(query.get('symKey') ?? '') && query.get('relay-protocol') === 'irn') return 'walletconnect';
  }
  return 'unsupported';
}

// Public setup QR selects a provider only. It conveys no session or credential.
export function parseExchangeSetup(raw) {
  if (typeof raw !== 'string' || raw.length > 512 || raw.includes('\\')) throw new Error('Invalid setup code.');
  const keys = [...raw.matchAll(/"([^"\\]*)"\s*:/g)].map(match => match[1]);
  if (keys.length !== 3 || new Set(keys).size !== 3 ||
      !['protocol', 'version', 'exchangeId'].every(key => keys.includes(key))) throw new Error('Unexpected setup fields.');
  const value = JSON.parse(raw);
  if (!value || Array.isArray(value) || Object.keys(value).length !== 3 ||
      value.protocol !== 'I-MORTAL/EXCHANGE-SETUP' || value.version !== 1 ||
      typeof value.exchangeId !== 'string' || !/^[a-z][a-z0-9-]{1,31}$/.test(value.exchangeId)) throw new Error('Invalid setup protocol.');
  return Object.freeze({ protocol: value.protocol, version: value.version, exchangeId: value.exchangeId });
}
export function drawExchangeSetup(canvas, exchangeId, encoder) {
  const value = parseExchangeSetup(JSON.stringify({ protocol: 'I-MORTAL/EXCHANGE-SETUP', version: 1, exchangeId }));
  if (typeof encoder !== 'function') throw new Error('QR display unavailable.');
  const qr = encoder(0, 'M'); qr.addData(JSON.stringify(value), 'Byte'); qr.make();
  const count = qr.getModuleCount(), scale = 6, quiet = 4;
  canvas.width = canvas.height = (count + quiet * 2) * scale;
  const context = canvas.getContext('2d');
  context.fillStyle = '#fff'; context.fillRect(0, 0, canvas.width, canvas.height);
  context.fillStyle = '#000';
  for (let row = 0; row < count; row++) for (let column = 0; column < count; column++)
    if (qr.isDark(row, column)) context.fillRect((column + quiet) * scale, (row + quiet) * scale, scale, scale);
}
