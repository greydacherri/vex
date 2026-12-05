// Letter-scramble reveal for headings and eyebrows. Screen readers get the real text from a visually hidden
// copy; the animated copy is aria-hidden. Skipped entirely when reduced motion is requested.

const GLYPHS = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789%#&/=<>';

function run(el, final, duration) {
  const start = performance.now();
  const n = final.length;
  const pick = () => GLYPHS[(Math.random() * GLYPHS.length) | 0];
  let shown = 0;
  function tick(now) {
    const p = Math.min(1, (now - start) / duration);
    if (p < 1 && now - shown < 45) { requestAnimationFrame(tick); return; } // about 22 changes a second
    shown = now;
    const fixed = Math.floor(p * p * (3 - 2 * p) * (n + 1)); // smoothstep, settles left to right
    let s = '';
    for (let i = 0; i < n; i++) {
      const ch = final[i];
      s += i < fixed || ch === ' ' ? ch : pick();
    }
    el.textContent = p < 1 ? s : final;
    if (p < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

export function setupScramble(nodes, { reduced }) {
  if (reduced || !('IntersectionObserver' in window)) return;
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      io.unobserve(e.target);
      const vis = e.target.querySelector('[data-scramble-vis]');
      if (vis) run(vis, vis.dataset.final, 650 + Math.min(900, vis.dataset.final.length * 28));
    }
  }, { rootMargin: '0px 0px -12% 0px' });
  for (const el of nodes) {
    const text = el.textContent.trim();
    const sr = document.createElement('span');
    sr.className = 'sr-only';
    sr.textContent = text;
    const vis = document.createElement('span');
    vis.setAttribute('aria-hidden', 'true');
    vis.dataset.scrambleVis = '';
    vis.dataset.final = text;
    vis.textContent = text;
    el.replaceChildren(sr, vis);
    io.observe(el);
  }
}
