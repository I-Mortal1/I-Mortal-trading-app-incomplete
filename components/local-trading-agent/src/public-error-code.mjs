// Public diagnostic projection only. Never retain or rethrow provider objects.
export function publicErrorCode(error, allowed, fallback) {
 try {
  if (!error || typeof error !== 'object') return fallback;
  const descriptor = Object.getOwnPropertyDescriptor(error, 'message');
  if (descriptor && Object.hasOwn(descriptor, 'value') &&
      typeof descriptor.value === 'string' && allowed.has(descriptor.value)) return descriptor.value;
 } catch { /* Revoked proxies and metadata failures remain private. */ }
 return fallback;
}
