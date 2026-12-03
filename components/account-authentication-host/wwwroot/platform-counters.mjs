// Display only server aggregates; never infer profits from $0.05 times trade counts.
export function presentStatistics(data) {
  const count = Number.isSafeInteger(data?.registeredUsers) && data.registeredUsers >= 0
    ? new Intl.NumberFormat().format(data.registeredUsers) : '—';
  // Current host has no verified profit source. Do not accept unverified numeric totals.
  return { count, profit: 'Not available', note: data?.scope === 'development-process-only'
    ? 'Development registrations only · resets on host restart. Verified total agent net profit is not connected.'
    : 'Verified platform totals are not connected.' };
}
async function refresh() {
  try {
    const response = await fetch('/platform/statistics', { credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(8000) });
    if (!response.ok) throw new Error('Unavailable');
    const view = presentStatistics(await response.json());
    document.querySelectorAll('[data-platform-users]').forEach(node => { node.textContent = view.count; });
    document.querySelectorAll('[data-platform-profit]').forEach(node => { node.textContent = view.profit; });
    document.querySelectorAll('[data-platform-counter-note]').forEach(node => { node.textContent = view.note; });
  } catch {
    document.querySelectorAll('[data-platform-users]').forEach(node => { node.textContent = '—'; });
    document.querySelectorAll('[data-platform-counter-note]').forEach(node => { node.textContent = 'Platform totals temporarily unavailable.'; });
  }
}
if (typeof document !== 'undefined') {
  void refresh();
  setInterval(() => { if (!document.hidden) void refresh(); }, 60000);
}
