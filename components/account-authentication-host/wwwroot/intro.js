const screen = document.getElementById('intro-screen');
const video = document.getElementById('intro-video');
const play = document.getElementById('intro-play');
let finished = false;
async function finish() {
  if (finished) return;
  finished = true;
  video.pause();
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (!reducedMotion && typeof screen.animate === 'function') {
    screen.classList.add('intro-fading');
    const fade = screen.animate([{ opacity: 1 }, { opacity: 0 }], {
      duration: 1600, easing: 'ease-in-out', fill: 'forwards'
    });
    await fade.finished.catch(() => {});
  }
  screen.close();
  document.body.classList.remove('intro-playing');
  document.querySelector('.view:not([hidden]) h2')?.focus();
}
async function start() {
  try { await video.play(); }
  catch {
    if (finished) return;
    play.hidden = false;
    document.getElementById('intro-status').textContent = 'Choose Play intro, or click anywhere else to continue.';
  }
}
{
  // The HTML already shows the intro before scripts or account requests finish.
  screen.removeAttribute('open');
  screen.showModal();
  document.body.classList.add('intro-playing');
  screen.focus();
  video.addEventListener('ended', finish);
  video.addEventListener('error', finish);
  video.querySelector('source').addEventListener('error', finish);
  screen.addEventListener('click', finish);
  screen.addEventListener('keydown', event => {
    if (event.target === screen && (event.key === 'Enter' || event.key === ' ')) {
      event.preventDefault(); finish();
    }
  });
  play.addEventListener('click', event => { event.stopPropagation(); play.hidden = true; void start(); });
  screen.addEventListener('cancel', event => { event.preventDefault(); finish(); });
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    play.hidden = false;
    document.getElementById('intro-status').textContent = 'Choose Play intro, or click anywhere else to continue.';
  } else {
    void start();
  }
}
