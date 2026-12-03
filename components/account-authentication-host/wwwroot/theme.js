(() => {
  const key = 'imortal-ui-theme';
  const preference = window.matchMedia('(prefers-color-scheme: dark)');
  const valid = (value) => ['light','dark','auto'].includes(value);
  let selected = null;
  try {
    const stored = localStorage.getItem(key);
    if (valid(stored)) selected = stored;
  } catch { /* Theme switching also works when storage is unavailable. */ }

  function apply() {
    const theme = selected && selected !== 'auto' ? selected : (preference.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
    for (const button of document.querySelectorAll('[data-theme-toggle]')) {
      button.setAttribute('aria-checked', String(theme === 'dark'));
    }
    for (const button of document.querySelectorAll('[data-theme-choice]')) {
      button.setAttribute('aria-pressed', String(button.dataset.themeChoice === (document.querySelector('[data-theme-choice=auto]') ? (selected ?? 'auto') : theme)));
    }
  }

  window.addEventListener('imortal-theme-refresh', apply);
  // Apply before the stylesheet loads to avoid flashing the wrong theme.
  apply();
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    for (const button of document.querySelectorAll('[data-theme-toggle]')) {
      button.addEventListener('click', () => {
        selected = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
        try { localStorage.setItem(key, selected); } catch { }
        apply();
      });
    }
    document.addEventListener('click', event => {
      const button = event.target.closest('[data-theme-choice]');
      if (!button || !valid(button.dataset.themeChoice)) return;
      selected = button.dataset.themeChoice;
      try { localStorage.setItem(key, selected); } catch { }
      apply();
    });
  });
  preference.addEventListener('change', () => { if (selected === null || selected === 'auto') apply(); });
  window.addEventListener('storage', (event) => {
    if (event.key !== key && event.key !== null) return;
    selected = valid(event.newValue) ? event.newValue : null;
    apply();
  });
})();
