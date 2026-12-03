const safeImage = value => typeof value === 'string' &&
  /^\/images\/ui\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(png|jpe?g|webp|svg)$/.test(value);

export async function startBackgroundCarousel(config) {
  const sources = [...new Set([config?.src, ...(Array.isArray(config?.slides) ? config.slides : [])]
    .filter(safeImage))].slice(0, 20);
  if (!sources.length) return;
  const background = document.getElementById('login-background');
  const toggle = document.getElementById('background-toggle');
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const interval = Number.isFinite(config.intervalMs) ? Math.min(60000, Math.max(5000, config.intervalMs)) : 8000;
  const cache = new Map(), failed = new Set();
  let current = null, index = -1, changing = false, timer = null;
  let playing = !reducedMotion.matches, userControlled = false;
  let hovering = false, scrolling = false, scrollTimer = null, animations = [];
  let touchOverArtwork = false;

  const slowed = () => hovering || scrolling;

  function updateControls() {
    const multiple = sources.length - failed.size > 1;
    toggle.hidden = !current || !multiple;
    toggle.setAttribute('aria-label', playing ? 'Pause background carousel' : 'Resume background carousel');
    toggle.title = playing ? 'Click to pause. Hover or scroll over the artwork to slow it down.' : 'Background paused. Click to resume.';
  }

  function syncMotion() {
    for (const animation of animations) {
      animation.updatePlaybackRate(slowed() ? 0.4 : 1);
      if (!playing || document.hidden) animation.pause();
      else if (animation.playState === 'paused') animation.play();
    }
  }

  function schedule() {
    clearTimeout(timer);
    if (playing && !document.hidden && !changing && sources.length - failed.size > 1)
      timer = setTimeout(() => void show(index + 1), interval * (slowed() ? 2.5 : 1));
  }

  function load(source) {
    if (cache.has(source)) return cache.get(source);
    const promise = (async () => {
      const image = new Image();
      image.alt = '';
      image.className = 'background-slide';
      image.decoding = 'async';
      image.src = source;
      let timeout;
      try {
        await Promise.race([image.decode(), new Promise((_, reject) => {
          timeout = setTimeout(() => { image.src = ''; reject(new Error('Background load timeout')); }, 15000);
        })]);
        return image;
      } finally { clearTimeout(timeout); }
    })();
    cache.set(source, promise);
    return promise;
  }

  async function show(requested, direction = 1) {
    if (changing) return;
    changing = true;
    clearTimeout(timer);
    updateControls();
    let target = (requested % sources.length + sources.length) % sources.length, incoming = null;
    try {
      for (let attempt = 0; attempt < sources.length; attempt++) {
        if (!failed.has(sources[target])) {
          try { incoming = await load(sources[target]); break; }
          catch { failed.add(sources[target]); cache.delete(sources[target]); }
        }
        target = (target + direction + sources.length) % sources.length;
      }
      if (!incoming || incoming === current) return;
      // A click during image loading must not start a transition after pausing.
      if (current && (!playing || document.hidden)) return;
      const outgoing = current;
      if (!outgoing || reducedMotion.matches || document.hidden) {
        incoming.classList.add('is-active');
        background.replaceChildren(incoming);
      } else {
        incoming.classList.remove('is-active');
        background.append(incoming);
        // Establish the starting opacity before activating the incoming slide.
        void incoming.offsetWidth;
        incoming.classList.add('is-active');
        outgoing.classList.remove('is-active');
        void incoming.offsetWidth;
        animations = background.getAnimations({ subtree: true });
        syncMotion();
        await Promise.all(animations.map(animation => animation.finished.catch(() => {})));
        animations = [];
        outgoing.remove();
      }
      current = incoming;
      index = target;
      background.hidden = false;
      document.body.classList.add('has-login-background');
      // Keep the decoded-image cache bounded for phone memory usage.
      for (const source of cache.keys()) {
        if (cache.size <= 3) break;
        if (source !== sources[index]) cache.delete(source);
      }
    } finally {
      changing = false;
      updateControls();
      schedule();
    }
  }

  function overArtwork(event) {
    if (!current || document.querySelector('dialog[open]')) return false;
    if (event.target === toggle) return true;
    if (event.target.closest?.('.access-panel, .introduction, .site-header, .site-footer, a, button, input, textarea, select, label, dialog')) return false;
    const bounds = current.getBoundingClientRect();
    return event.clientX >= bounds.left && event.clientX <= bounds.right &&
      event.clientY >= bounds.top && event.clientY <= bounds.bottom;
  }
  function refreshSpeed() { syncMotion(); schedule(); }
  document.addEventListener('pointermove', event => {
    if (event.pointerType === 'touch') return;
    const next = overArtwork(event);
    if (next !== hovering) { hovering = next; refreshSpeed(); }
  }, { passive: true });
  document.addEventListener('pointerleave', () => { hovering = false; refreshSpeed(); });
  function slowAfterScroll() {
    scrolling = true;
    clearTimeout(scrollTimer);
    scrollTimer = setTimeout(() => { scrolling = false; refreshSpeed(); }, 3000);
    refreshSpeed();
  }
  document.addEventListener('wheel', event => {
    if (overArtwork(event)) slowAfterScroll();
  }, { passive: true });
  document.addEventListener('pointerdown', event => {
    if (event.pointerType === 'touch') touchOverArtwork = overArtwork(event);
  }, { passive: true });
  document.addEventListener('pointermove', event => {
    if (event.pointerType === 'touch' && touchOverArtwork) slowAfterScroll();
  }, { passive: true });
  window.addEventListener('scroll', () => {
    if (touchOverArtwork) slowAfterScroll();
  }, { passive: true });
  document.addEventListener('pointerdown', event => {
    if (event.pointerType !== 'touch') touchOverArtwork = false;
  }, { passive: true });
  document.addEventListener('click', event => {
    if (!overArtwork(event)) return;
    userControlled = true;
    playing = !playing;
    updateControls(); syncMotion(); schedule();
  });
  reducedMotion.addEventListener('change', () => {
    if (reducedMotion.matches) playing = false;
    else if (!userControlled) playing = true;
    updateControls(); syncMotion(); schedule();
  });
  document.addEventListener('visibilitychange', () => { syncMotion(); schedule(); });
  window.addEventListener('pagehide', () => clearTimeout(timer));
  window.addEventListener('pageshow', schedule);
  await show(0);
}
