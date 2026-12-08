// Background canvas: hundreds of long threads run across the page like a loose weave. They ripple slowly,
// gather towards a few drifting knots, part around the cursor and shift a little as the page scrolls. Small red
// beads slide along some of them. Decorative only (aria-hidden). Drawn once when reduced motion is requested;
// paused while the tab is hidden.

const RED = '217, 68, 42';
const INK = '21, 20, 18';
const GROUPS = 4;          // threads are stroked in a few alpha groups, so the weave has depth
const CURSOR_R2 = 26000;   // squared radius (px²) in which threads part around the cursor
const CURSOR_PUSH = 40;    // how far (px) a thread right under the cursor is pushed aside

// Small seeded PRNG so the weave has the same layout on every load.
function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 16807) % 2147483647; return s / 2147483647; }; // Park-Miller, exact in doubles
}

export function startThreads(canvas, { reduced }) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const narrow = window.innerWidth < 700;
  const N = narrow ? 220 : 620;   // threads
  const SEG = narrow ? 20 : 26;   // segments per thread
  const r = rng(11);

  const threads = Array.from({ length: N }, () => ({
    y0: r() * 1.3 - 0.15,          // resting height, as a fraction of the viewport (overscans above and below)
    ph: r() * Math.PI * 2,
    amp: 0.012 + r() * 0.022,      // ripple height, as a fraction of the viewport
    fq: 0.6 + r() * 0.9,           // ripples across the width
    sp: 0.12 + r() * 0.18,         // ripple speed
    knot: (r() * 4) | 0,           // which knot this thread is drawn towards
    pull: 0.25 + r() * 0.45,
  }));
  const knots = Array.from({ length: 4 }, (_, i) => ({ x: 0.15 + i * 0.24, y: 0.2 + r() * 0.6, ph: r() * Math.PI * 2 }));
  const beads = Array.from({ length: narrow ? 24 : 70 }, () => ({ s: (r() * N) | 0, u: r(), v: 0.0015 + r() * 0.003 }));

  let mx = -1e4, my = -1e4;
  window.addEventListener('pointermove', (e) => { mx = e.clientX; my = e.clientY; }, { passive: true });

  const paths = new Array(N);
  for (let i = 0; i < N; i++) paths[i] = new Float32Array((SEG + 1) * 2);

  function frame(t) {
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const w = window.innerWidth, h = window.innerHeight;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const scroll = window.scrollY / h;
    const K = knots.map((k) => ({ x: k.x * w, y: (k.y + 0.1 * Math.sin(t * 0.22 + k.ph + scroll * 1.2)) * h }));
    const groups = Array.from({ length: GROUPS }, () => new Path2D());

    for (let i = 0; i < N; i++) {
      const th = threads[i], k = K[th.knot], P = paths[i];
      // the resting height drifts with scroll, a little more for threads pulled harder, and wraps around
      const base = (((th.y0 - scroll * 0.2 * (0.5 + th.pull)) % 1.3) + 1.3) % 1.3 - 0.15;
      for (let s = 0; s <= SEG; s++) {
        const f = s / SEG;
        const x = f * (w + 80) - 40;
        let y = (base + th.amp * Math.sin(f * th.fq * Math.PI * 2 + t * th.sp + th.ph)) * h;
        // gather towards the knot, strongest at the knot's x
        const g = Math.exp(-(((x - k.x) / (w * 0.24)) ** 2)) * th.pull;
        y += (k.y - y) * g;
        // part around the cursor
        const dx = x - mx, dy = y - my, d2 = dx * dx + dy * dy;
        if (d2 < CURSOR_R2) y += (dy >= 0 ? 1 : -1) * (1 - d2 / CURSOR_R2) * CURSOR_PUSH;
        P[s * 2] = x; P[s * 2 + 1] = y;
      }
      const path = groups[i % GROUPS];
      path.moveTo(P[0], P[1]);
      for (let s = 1; s < SEG; s++) {
        path.quadraticCurveTo(P[s * 2], P[s * 2 + 1], (P[s * 2] + P[s * 2 + 2]) / 2, (P[s * 2 + 1] + P[s * 2 + 3]) / 2);
      }
    }
    ctx.lineWidth = 0.6;
    groups.forEach((p, gi) => { ctx.strokeStyle = `rgba(${INK}, ${(0.03 + gi * 0.014).toFixed(3)})`; ctx.stroke(p); });

    // red beads sliding along their threads, each with a short trail
    const at = (P, u) => {
      const q = Math.max(0, Math.min(0.9999, u)) * SEG, s = q | 0, f = q - s;
      return [P[s * 2] + (P[s * 2 + 2] - P[s * 2]) * f, P[s * 2 + 1] + (P[s * 2 + 3] - P[s * 2 + 1]) * f];
    };
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = `rgba(${RED}, 0.4)`;
    ctx.fillStyle = `rgba(${RED}, 0.85)`;
    for (const b of beads) {
      if (!reduced) {
        b.u += b.v;
        if (b.u > 1) { b.u = 0; b.s = (Math.random() * N) | 0; }
      }
      const P = paths[b.s];
      ctx.beginPath();
      for (let j = 0; j <= 8; j++) {
        const [x, y] = at(P, b.u - 0.04 + j * 0.005);
        if (j) ctx.lineTo(x, y); else ctx.moveTo(x, y);
      }
      ctx.stroke();
      const [x, y] = at(P, b.u);
      ctx.beginPath(); ctx.arc(x, y, 1.8, 0, Math.PI * 2); ctx.fill();
    }

    // the knots themselves: faint breathing rings
    ctx.lineWidth = 1;
    ctx.strokeStyle = `rgba(${RED}, 0.35)`;
    for (const k of K) {
      ctx.beginPath(); ctx.arc(k.x, k.y, 5 + 2 * Math.sin(t * 2 + k.x), 0, Math.PI * 2); ctx.stroke();
    }
  }

  if (reduced) {
    const still = () => frame(0);
    window.addEventListener('resize', still);
    window.addEventListener('scroll', still, { passive: true });
    still();
    return;
  }
  const t0 = performance.now();
  const loop = (now) => {
    if (!document.hidden) frame((now - t0) / 1000);
    requestAnimationFrame(loop);
  };
  requestAnimationFrame(loop);
}
