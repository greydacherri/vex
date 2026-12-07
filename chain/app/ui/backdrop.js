// Background for the app: the landing page's moving threads (from site/motion.js), behind every screen.
// Adapted from Quantaquill (https://github.com/quantaquill-app/quantaquill), MIT License,
// Copyright (c) 2026 Lattice contributors. Decorative only; draws nothing the app depends on.
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
const INK = '21,20,18', RED = '226,67,42';

// ---------- 5. Weave: thousands of threads flowing behind the whole site, gathering into knots and spreading again ----------
function weave(cv) {
  const mob = innerWidth < 700, N = mob ? 220 : 620, SEG = mob ? 20 : 26;
  let seed = 11; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const strands = Array.from({ length: N }, () => ({ y0: rnd() * 1.3 - 0.15, ph: rnd() * 6.283, amp: 0.012 + rnd() * 0.022, fq: 0.6 + rnd() * 0.9, sp: 0.12 + rnd() * 0.18, knot: (rnd() * 4) | 0, pull: 0.25 + rnd() * 0.45 }));
  const knots = Array.from({ length: 4 }, (_, i) => ({ x: 0.15 + i * 0.24, y: 0.2 + rnd() * 0.6, ph: rnd() * 6.283 }));
  const sigs = Array.from({ length: mob ? 24 : 70 }, () => ({ s: (rnd() * N) | 0, u: rnd(), v: 0.0015 + rnd() * 0.003 }));
  let mx = -1e4, my = -1e4;
  addEventListener('pointermove', (e) => { mx = e.clientX; my = e.clientY; }, { passive: true });
  const BK = 4;
  const draw = (t) => {
    const d = Math.min(2, devicePixelRatio || 1), w = innerWidth, h = innerHeight;
    if (cv.width !== w * d || cv.height !== h * d) { cv.width = w * d; cv.height = h * d; }
    const ctx = cv.getContext('2d'); ctx.setTransform(d, 0, 0, d, 0, 0); ctx.clearRect(0, 0, w, h);
    const sc = scrollY / h;
    const K = knots.map((k) => ({ x: k.x * w, y: (k.y + 0.1 * Math.sin(t * 0.22 + k.ph + sc * 1.2)) * h }));
    const paths = Array.from({ length: BK }, () => new Path2D());
    const pos = new Array(N);
    for (let i = 0; i < N; i++) {
      const s = strands[i], kn = K[s.knot], pts = new Array(SEG + 1);
      const yb = ((s.y0 - sc * 0.2 * (0.5 + s.pull)) % 1.3 + 1.3) % 1.3 - 0.15;
      for (let j = 0; j <= SEG; j++) {
        const u = j / SEG, x = u * (w + 80) - 40;
        let y = (yb + s.amp * Math.sin(u * s.fq * 6.283 + t * s.sp + s.ph)) * h;
        // gather into the knot: strongest right at the knot's x, fading away from it
        const g = Math.exp(-Math.pow((x - kn.x) / (w * 0.24), 2)) * s.pull;
        y += (kn.y - y) * g;
        const dx = x - mx, dy = y - my, dd = dx * dx + dy * dy;
        if (dd < 26000) y += (dy >= 0 ? 1 : -1) * (1 - dd / 26000) * 40;
        pts[j] = [x, y];
      }
      pos[i] = pts;
      const p = paths[i % BK]; p.moveTo(pts[0][0], pts[0][1]);
      for (let j = 1; j < SEG; j++) { const mxp = (pts[j][0] + pts[j + 1][0]) / 2, myp = (pts[j][1] + pts[j + 1][1]) / 2; p.quadraticCurveTo(pts[j][0], pts[j][1], mxp, myp); }
    }
    ctx.lineWidth = 0.6;
    paths.forEach((p, k) => { ctx.strokeStyle = `rgba(${INK},${(0.03 + k * 0.014).toFixed(3)})`; ctx.stroke(p); });
    // signals running along the threads
    for (const g of sigs) {
      g.u += g.v; if (g.u > 1) { g.u = 0; g.s = (Math.random() * N) | 0; }
      const pts = pos[g.s];
      const at = (u) => { const f = Math.max(0, Math.min(0.9999, u)) * SEG, j = f | 0, r = f - j; return [pts[j][0] + (pts[j + 1][0] - pts[j][0]) * r, pts[j][1] + (pts[j + 1][1] - pts[j][1]) * r]; };
      const [x, y] = at(g.u);
      ctx.strokeStyle = `rgba(${RED},.4)`; ctx.lineWidth = 1.2; ctx.beginPath();
      for (let q = 0; q <= 8; q++) { const [a, b] = at(g.u - 0.04 + q * 0.005); q ? ctx.lineTo(a, b) : ctx.moveTo(a, b); } ctx.stroke();
      ctx.fillStyle = `rgba(${RED},.85)`; ctx.beginPath(); ctx.arc(x, y, 1.8, 0, 6.283); ctx.fill();
    }
    // the knots themselves
    for (const k of K) { ctx.strokeStyle = `rgba(${RED},.35)`; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(k.x, k.y, 5 + 2 * Math.sin(t * 2 + k.x), 0, 6.283); ctx.stroke(); }
  };
  if (reduce) { draw(0); addEventListener('resize', () => draw(0)); return; }
  const t0 = performance.now();
  const tick = (now) => { if (!document.hidden) draw((now - t0) / 1000); requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
}

const cv = document.getElementById('drift');
if (cv) weave(cv);
