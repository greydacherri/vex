// Adapted from Quantaquill (https://github.com/quantaquill-app/quantaquill), MIT License,
// Copyright (c) 2026 Lattice contributors. See site/LICENSE-quantaquill.txt.
// Vex changes: pipeline labels and node glyphs, marquee label, text-motion selectors.
// Moving parts of the home page. Everything pauses when off screen and respects reduced motion.
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
const INK = '21,20,18', RED = '226,67,42';

function fit(cv) {
  const r = cv.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1);
  if (cv.width !== Math.round(r.width * d) || cv.height !== Math.round(r.height * d)) { cv.width = Math.round(r.width * d); cv.height = Math.round(r.height * d); }
  const ctx = cv.getContext('2d'); ctx.setTransform(d, 0, 0, d, 0, 0); return { ctx, w: r.width, h: r.height };
}
function loop(cv, draw) {
  let on = false, raf = 0, t0 = performance.now();
  const tick = (t) => { draw((t - t0) / 1000); if (on && !reduce) raf = requestAnimationFrame(tick); };
  new IntersectionObserver(([e]) => { on = e.isIntersecting; cancelAnimationFrame(raf); if (on) raf = requestAnimationFrame(tick); }).observe(cv);
  document.addEventListener('visibilitychange', () => { cancelAnimationFrame(raf); if (!document.hidden && on) raf = requestAnimationFrame(tick); });
  addEventListener('resize', () => draw((performance.now() - t0) / 1000));
  draw(0);
}

// ---------- 1. The lattice: a skewed 3D lattice with a little noise on every point (the "errors" in Learning With Errors) ----------
// opts: dims [nx,ny,nz], signals, label, fill (share of the canvas), spin, tilt
export function lattice(cv, opts = {}) {
  const [NX, NY, NZ] = opts.dims || [6, 6, 6], B = [[1, 0.18, 0.05], [0.28, 1, 0.12], [0.08, 0.3, 1]];
  const pts = [];
  for (let i = 0; i < NX; i++) for (let j = 0; j < NY; j++) for (let k = 0; k < NZ; k++) {
    const a = i - (NX - 1) / 2, b = j - (NY - 1) / 2, c = k - (NZ - 1) / 2;
    pts.push({ i, j, k, p: [a * B[0][0] + b * B[1][0] + c * B[2][0], a * B[0][1] + b * B[1][1] + c * B[2][1], a * B[0][2] + b * B[1][2] + c * B[2][2]], ph: Math.random() * 6.28 });
  }
  const idx = (i, j, k) => (i * NY + j) * NZ + k;
  const edges = [];
  for (const q of pts) { if (q.i + 1 < NX) edges.push([idx(q.i, q.j, q.k), idx(q.i + 1, q.j, q.k)]); if (q.j + 1 < NY) edges.push([idx(q.i, q.j, q.k), idx(q.i, q.j + 1, q.k)]); if (q.k + 1 < NZ) edges.push([idx(q.i, q.j, q.k), idx(q.i, q.j, q.k + 1)]); }
  const nb = pts.map(() => []); edges.forEach(([a, b]) => { nb[a].push(b); nb[b].push(a); });
  const sig = Array.from({ length: opts.signals ?? 7 }, () => ({ a: (Math.random() * pts.length) | 0, b: 0, t: Math.random(), trail: [], sp: 0.02 + Math.random() * 0.03 }));
  sig.forEach((s) => { s.b = nb[s.a][(Math.random() * nb[s.a].length) | 0]; });
  const secret = idx(NX >> 1, (NY >> 1) - 1, NZ >> 1);
  const ext = Math.max(NX * 1.36, NY * 1.48, NZ * 1.17);
  let rx = opts.tilt ?? -0.45, ry = 0.6, vx = 0, base = opts.spin ?? 0.0035, vy = base, drag = null, mx = 0, my = 0, px = -1e4, py = -1e4;
  cv.addEventListener('pointerdown', (e) => { if (opts.noDrag) return; drag = [e.clientX, e.clientY]; cv.setPointerCapture(e.pointerId); cv.classList.add('grab'); });
  cv.addEventListener('pointermove', (e) => {
    const r = cv.getBoundingClientRect(); mx = (e.clientX - r.left) / r.width - 0.5; my = (e.clientY - r.top) / r.height - 0.5; px = e.clientX - r.left; py = e.clientY - r.top;
    if (!drag) return; vy = (e.clientX - drag[0]) * 0.0009; vx = (e.clientY - drag[1]) * 0.0009; ry += vy * 4; rx += vx * 4; drag = [e.clientX, e.clientY];
  });
  cv.addEventListener('pointerleave', () => { px = py = -1e4; });
  cv.addEventListener('pointerup', () => { drag = null; cv.classList.remove('grab'); });
  const BK = 6; // edges are batched by depth into a few paths so thousands of threads stay smooth
  loop(cv, (t) => {
    const { ctx, w, h } = fit(cv);
    ctx.clearRect(0, 0, w, h);
    if (!drag) { ry += vy; rx += vx; vy += (base - vy) * 0.02; vx += (0 - vx) * 0.03; }
    const cy = Math.cos(ry + mx * 0.4), sy = Math.sin(ry + mx * 0.4), cx = Math.cos(rx + my * 0.3), sx = Math.sin(rx + my * 0.3);
    const S = (opts.wide ? Math.max(w * 0.95, h) : Math.min(w, h)) * (opts.fill ?? 0.62) / ext, D = ext * 1.4;
    const P = pts.map((q) => {
      const n = 0.07 * Math.sin(t * 1.3 + q.ph) + (opts.wave ? 0.25 * Math.sin(t * 0.9 + q.i * 0.35 + q.k * 0.5) : 0);
      let [x, y, z] = [q.p[0] + n * 0.3, q.p[1] + n, q.p[2] - n * 0.5];
      [x, z] = [x * cy + z * sy, -x * sy + z * cy];
      [y, z] = [y * cx - z * sx, y * sx + z * cx];
      const f = D / (D + z); let X = w / 2 + x * S * f, Y = h / 2 + y * S * f;
      const dx = X - px, dy = Y - py, dd = dx * dx + dy * dy; // ripple away from the cursor
      if (dd < 22000) { const k2 = (1 - dd / 22000) * 26; const dl = Math.sqrt(dd) || 1; X += dx / dl * k2; Y += dy / dl * k2; }
      return { x: X, y: Y, z, f };
    });
    const zs = P.map((p) => p.f), fmin = Math.min(...zs), fmax = Math.max(...zs), fr = (f) => (f - fmin) / (fmax - fmin + 1e-9);
    const paths = Array.from({ length: BK }, () => new Path2D());
    for (const [a, b] of edges) { const k = Math.min(BK - 1, (fr((P[a].f + P[b].f) / 2) * BK) | 0); paths[k].moveTo(P[a].x, P[a].y); paths[k].lineTo(P[b].x, P[b].y); }
    const ea = opts.edgeAlpha ?? 0.22;
    ctx.lineWidth = opts.lineWidth ?? 1;
    paths.forEach((pth, k) => { ctx.strokeStyle = `rgba(${INK},${(0.03 + ea * (k + 1) / BK).toFixed(3)})`; ctx.stroke(pth); });
    const dots = Array.from({ length: BK }, () => new Path2D());
    const dotR = opts.dot ?? 1;
    P.forEach((p) => { const k = Math.min(BK - 1, (fr(p.f) * BK) | 0), r = dotR * (0.8 + 1.8 * fr(p.f)); dots[k].moveTo(p.x + r, p.y); dots[k].arc(p.x, p.y, r, 0, 6.283); });
    dots.forEach((pth, k) => { ctx.fillStyle = `rgba(${INK},${(0.15 + 0.7 * (k + 1) / BK).toFixed(3)})`; ctx.fill(pth); });
    for (const s of sig) {
      s.t += s.sp;
      if (s.t >= 1) { s.t = 0; const prev = s.a; s.a = s.b; const o2 = nb[s.a].filter((x) => x !== prev); s.b = o2[(Math.random() * o2.length) | 0]; }
      const A = P[s.a], Bp = P[s.b], x = A.x + (Bp.x - A.x) * s.t, y = A.y + (Bp.y - A.y) * s.t;
      s.trail.push([x, y]); if (s.trail.length > 16) s.trail.shift();
      ctx.strokeStyle = `rgba(${RED},.5)`; ctx.lineWidth = 1.8; ctx.beginPath(); s.trail.forEach(([u, v], k) => (k ? ctx.lineTo(u, v) : ctx.moveTo(u, v))); ctx.stroke();
      ctx.fillStyle = `rgb(${RED})`; ctx.beginPath(); ctx.arc(x, y, 2.6, 0, 6.283); ctx.fill();
    }
    if (opts.label === false) return;
    const k = P[secret], pr = 9 + 5 * Math.sin(t * 2.4);
    ctx.strokeStyle = `rgba(${RED},.9)`; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(k.x, k.y, pr, 0, 6.283); ctx.stroke();
    ctx.strokeStyle = `rgba(${RED},.3)`; ctx.beginPath(); ctx.arc(k.x, k.y, pr + 10, 0, 6.283); ctx.stroke();
    ctx.fillStyle = `rgb(${RED})`; ctx.beginPath(); ctx.arc(k.x, k.y, 4.5, 0, 6.283); ctx.fill();
    ctx.font = '12px SplineMono, monospace'; ctx.fillStyle = 'rgba(242,238,229,.85)'; const lbl = opts.label || 'your key, hidden in noise'; const tw = ctx.measureText(lbl).width;
    ctx.fillRect(k.x + pr + 12, k.y - 9, tw + 8, 18); ctx.fillStyle = `rgba(${INK},.85)`; ctx.fillText(lbl, k.x + pr + 16, k.y + 4);
  });
}

// ---------- 2. The pipeline: an action → signed in the browser → what the chain carries → checked by the vault ----------
export function pipeline(cv) {
  const st = { text: 'Send 0.4 ETH', bytes: new Uint8Array(64) };
  const parts = []; let next = 0, ci = 0, bi = 0;
  const hx = (b) => b.toString(16).padStart(2, '0');
  loop(cv, (t) => {
    const { ctx, w, h } = fit(cv);
    ctx.clearRect(0, 0, w, h);
    const mob = w < 600, X = mob ? [0.1, 0.34, 0.6, 0.82] : [0.07, 0.3, 0.56, 0.8], y = h * 0.5;
    const nodes = X.map((f) => f * w);
    const labels = mob ? ['You', 'Sign', 'Chain', 'Vault'] : ['You write', 'Signed here', 'What the chain sees', 'Vault verifies'];
    // track
    ctx.strokeStyle = `rgba(${INK},.18)`; ctx.setLineDash([2, 6]); ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(nodes[0], y); ctx.lineTo(w, y); ctx.stroke(); ctx.setLineDash([]);
    // the danger zone in the middle
    ctx.fillStyle = 'rgba(226,67,42,.06)'; ctx.fillRect(nodes[1] + 36, y - h * 0.4, nodes[3] - nodes[1] - 72, h * 0.8);
    // spawn
    if (t > next) {
      next = t + 0.16;
      const ch = st.text[ci % st.text.length]; ci++;
      parts.push({ x: nodes[0], ch, hex: hx(st.bytes[bi++ % st.bytes.length]), dy: (Math.random() - 0.5) * h * 0.42, v: 0.9 + Math.random() * 0.25 });
    }
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    for (let i = parts.length - 1; i >= 0; i--) {
      const p = parts[i]; p.x += p.v * Math.max(1.4, w / 520);
      if (p.x > w + 10) { parts.splice(i, 1); continue; }
      const sealed = p.x > nodes[1] && p.x < nodes[3];
      const spread = p.x > nodes[3] ? 0.15 : Math.sin(Math.min(1, Math.max(0, (p.x - nodes[0]) / (nodes[3] - nodes[0]))) * Math.PI);
      const yy = y + p.dy * spread;
      if (sealed) { ctx.font = `${mob ? 10 : 12}px SplineMono, monospace`; ctx.fillStyle = `rgba(${RED},.9)`; ctx.fillText(p.hex, p.x, yy); }
      else { ctx.font = `500 ${mob ? 15 : 19}px Newsreader, serif`; ctx.fillStyle = `rgb(${INK})`; ctx.fillText(p.ch === ' ' ? '·' : p.ch, p.x, yy); }
    }
    // nodes
    nodes.forEach((x, i) => {
      const s = mob ? 22 : 30;
      ctx.fillStyle = i === 1 ? `rgb(${INK})` : '#f2eee5'; ctx.strokeStyle = `rgb(${INK})`; ctx.lineWidth = 1.5;
      if (i === 1) { const pulse = 1 + 0.08 * Math.sin(t * 5); ctx.save(); ctx.translate(x, y); ctx.scale(pulse, pulse); ctx.fillRect(-s, -s, s * 2, s * 2); ctx.restore(); }
      else if (i === 2) { ctx.beginPath(); ctx.arc(x, y, s, 0, 6.283); ctx.fill(); ctx.stroke(); }
      else { ctx.fillRect(x - s, y - s, s * 2, s * 2); ctx.strokeRect(x - s, y - s, s * 2, s * 2); }
      ctx.font = `${mob ? 10 : 12}px SplineMono, monospace`; ctx.fillStyle = i === 1 ? '#f2eee5' : `rgb(${INK})`;
      ctx.fillText(['Aa', 'ML-DSA', '#', '✓'][i], x, y + 1);
      ctx.fillStyle = i === 2 ? `rgb(${RED})` : `rgba(${INK},.7)`; ctx.fillText(labels[i].toUpperCase(), x, y + s + 22);
    });
  });
  return (text, bytes) => { st.text = text || ' '; st.bytes = bytes; ci = 0; bi = 0; };
}

// ---------- 3. Small things: scroll reveal, counters, marquee ----------
export function reveal() {
  const els = document.querySelectorAll('[data-view=home] .eb, [data-view=home] h2, [data-view=home] .lede, [data-view=home] .cta, .prod, .facts > div, .duel, .pipe-art, .hn-copy p, .hn-copy .btn, .orb-cap, .compare table, .card, .cta-band');
  els.forEach((e, i) => { e.classList.add('rv'); e.style.transitionDelay = (i % 4) * 70 + 'ms'; });
  if (reduce) { els.forEach((e) => e.classList.add('in')); return; }
  const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } }), { threshold: 0.15 });
  els.forEach((e) => io.observe(e));
}
export function counters() {
  document.querySelectorAll('[data-count]').forEach((el) => {
    const end = Number(el.dataset.count), suf = el.dataset.suffix || '';
    const io = new IntersectionObserver(([e]) => {
      if (!e.isIntersecting) return; io.disconnect();
      const t0 = performance.now(), dur = reduce ? 0 : 1400;
      const step = (t) => { const k = dur ? Math.min(1, (t - t0) / dur) : 1, v = Math.round(end * (1 - Math.pow(1 - k, 3))); el.textContent = v.toLocaleString('en-US') + suf; if (k < 1) requestAnimationFrame(step); };
      requestAnimationFrame(step);
    }, { threshold: 0.5 });
    io.observe(el);
  });
}
export function marquee(el, hexStr) {
  const chunk = hexStr.match(/.{1,48}/g).slice(0, 6).map((s) => `<span>${s}</span><b>Signed · ML-DSA-65</b>`).join('');
  el.innerHTML = `<div class="mq-track">${chunk}${chunk}</div>`;
}
export function onVisible(el, fn, threshold = 0.45) { const io = new IntersectionObserver(([e]) => { if (e.isIntersecting) { io.disconnect(); fn(); } }, { threshold }); io.observe(el); }

// ---------- 4. Drift: sealed letters, key cards and ciphertext tiles floating behind the whole site ----------
function sprite(kind, rnd) {
  const d = 2, W = { env: 150, card: 136, tile: 92 }[kind], H = { env: 98, card: 86, tile: 40 }[kind], pad = 24;
  const c = document.createElement('canvas'); c.width = (W + pad * 2) * d; c.height = (H + pad * 2) * d;
  const x = c.getContext('2d'); x.scale(d, d); x.translate(pad, pad);
  x.shadowColor = 'rgba(21,20,18,.22)'; x.shadowBlur = 18; x.shadowOffsetY = 8;
  const hexs = () => Array.from({ length: 4 }, () => ((rnd() * 65536) | 0).toString(16).padStart(4, '0')).join(' ');
  if (kind === 'env') {
    x.fillStyle = '#fbf9f4'; x.fillRect(0, 0, W, H); x.shadowColor = 'transparent';
    x.strokeStyle = '#151412'; x.lineWidth = 1.3; x.strokeRect(0.5, 0.5, W - 1, H - 1);
    x.beginPath(); x.moveTo(0, 0); x.lineTo(W / 2, H * 0.56); x.lineTo(W, 0); x.stroke();
    x.strokeStyle = 'rgba(21,20,18,.25)'; x.beginPath(); x.moveTo(0, H); x.lineTo(W * 0.4, H * 0.48); x.moveTo(W, H); x.lineTo(W * 0.6, H * 0.48); x.stroke();
    // wax seal with a lattice mark
    const sx = W / 2, sy = H * 0.56;
    x.fillStyle = '#e2432a'; x.beginPath(); for (let i = 0; i < 14; i++) { const a = i / 14 * 6.283, r = i % 2 ? 15 : 17; x.lineTo(sx + Math.cos(a) * r, sy + Math.sin(a) * r); } x.closePath(); x.fill();
    x.fillStyle = '#b8321e'; x.beginPath(); x.arc(sx, sy, 11, 0, 6.283); x.fill();
    x.fillStyle = '#f7d9cf'; for (let i = -1; i <= 1; i++) for (let j = -1; j <= 1; j++) { x.beginPath(); x.arc(sx + i * 5 + j * 1.2, sy + j * 5, 1.3, 0, 6.283); x.fill(); }
    x.font = '8px SplineMono, monospace'; x.fillStyle = 'rgba(21,20,18,.55)'; x.fillText('SEALED · ML-KEM-768', 8, H - 9);
  } else if (kind === 'card') {
    x.fillStyle = '#151412'; x.fillRect(0, 0, W, H); x.shadowColor = 'transparent';
    x.font = 'italic 500 15px Newsreader, serif'; x.fillStyle = '#f2eee5'; x.fillText('Key card', 12, 22);
    x.font = '9px SplineMono, monospace'; x.fillStyle = '#b9b2a5'; x.fillText(hexs().toUpperCase().replace(/ /g, '-').slice(0, 19), 12, H - 14);
    x.fillStyle = '#e2432a'; for (let i = 0; i < 4; i++) for (let j = 0; j < 3; j++) { x.globalAlpha = (i + j) % 3 ? 0.45 : 1; x.beginPath(); x.arc(W - 46 + i * 9 + j * 2, 18 + j * 9, 1.8, 0, 6.283); x.fill(); }
    x.globalAlpha = 1; x.strokeStyle = 'rgba(242,238,229,.25)'; x.beginPath(); x.moveTo(12, 36); x.lineTo(W - 12, 36); x.stroke();
  } else {
    x.fillStyle = '#e8e2d5'; x.fillRect(0, 0, W, H); x.shadowColor = 'transparent';
    x.font = '10px SplineMono, monospace'; x.fillStyle = '#e2432a'; x.fillText(hexs().slice(0, 14), 8, 17); x.fillStyle = 'rgba(21,20,18,.6)'; x.fillText(hexs().slice(0, 14), 8, 31);
  }
  return { c, w: W + pad * 2, h: H + pad * 2 };
}
export function drift(cv) {
  let seed = 7; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const mob = innerWidth < 700, n = mob ? 9 : 18;
  const kinds = ['env', 'env', 'card', 'tile', 'env', 'tile'];
  let objs = [];
  const make = () => {
    objs = Array.from({ length: n }, (_, i) => {
      const z = 0.35 + rnd() * 0.65;
      return { s: sprite(kinds[i % kinds.length], rnd), x: rnd() * innerWidth, y: rnd() * innerHeight * 1.2, z, r: (rnd() - 0.5) * 0.9, vr: (rnd() - 0.5) * 0.0025, f: rnd() * 6.28, vf: 0.004 + rnd() * 0.006, vx: (rnd() - 0.5) * 0.25, vy: 0.12 + rnd() * 0.25, ox: 0, oy: 0 };
    }).sort((a, b) => a.z - b.z);
  };
  document.fonts.ready.then(make); make();
  let mx = -999, my = -999, last = scrollY, sv = 0;
  addEventListener('pointermove', (e) => { mx = e.clientX; my = e.clientY; }, { passive: true });
  const draw = () => {
    const d = Math.min(2, devicePixelRatio || 1), w = innerWidth, h = innerHeight;
    if (cv.width !== w * d || cv.height !== h * d) { cv.width = w * d; cv.height = h * d; }
    const ctx = cv.getContext('2d'); ctx.setTransform(d, 0, 0, d, 0, 0); ctx.clearRect(0, 0, w, h);
    const dy = scrollY - last; last = scrollY; sv += (dy - sv) * 0.2;
    for (const o of objs) {
      o.x += o.vx; o.y += o.vy * o.z - dy * o.z * 0.55; o.r += o.vr + sv * 0.0004 * (o.z - 0.5); o.f += o.vf;
      // push away from the cursor
      const ddx = o.x + o.ox - mx, ddy = o.y + o.oy - my, dist = Math.hypot(ddx, ddy);
      if (dist < 160) { o.ox += ddx / dist * 2.2 * (1 - dist / 160); o.oy += ddy / dist * 2.2 * (1 - dist / 160); }
      o.ox *= 0.95; o.oy *= 0.95;
      const span = h + 260;
      if (o.y > h + 130) o.y -= span; if (o.y < -130) o.y += span;
      if (o.x > w + 130) o.x -= w + 260; if (o.x < -130) o.x += w + 260;
      const sc = (mob ? 0.55 : 0.8) * (0.55 + o.z * 0.6);
      ctx.save(); ctx.globalAlpha = 0.18 + o.z * 0.55;
      ctx.translate(o.x + o.ox, o.y + o.oy); ctx.rotate(o.r); ctx.scale(sc * (0.35 + 0.65 * Math.abs(Math.cos(o.f))), sc);
      ctx.drawImage(o.s.c, -o.s.w / 2, -o.s.h / 2, o.s.w, o.s.h); ctx.restore();
    }
  };
  if (reduce) { draw(); addEventListener('resize', draw); return; }
  const tick = () => { if (!document.hidden) draw(); requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
}

// ---------- 5. Weave: thousands of threads flowing behind the whole site, gathering into knots and spreading again ----------
export function weave(cv) {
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

// ---------- text motion: headings "decrypt" into place ----------
// Each heading arrives as random glyphs that resolve left to right, like a message being opened.
// Only static text is touched: anything with an id (filled in by the app) is left alone.
const GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789#%&+=<>/';
const rnd = () => GLYPHS[(Math.random() * GLYPHS.length) | 0];
const keep = (c) => /[\s.,:;·'’“”"!?()\-–—]/.test(c);
function textNodes(el) {
  const out = [], w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) if (w.currentNode.nodeValue.trim()) out.push(w.currentNode);
  return out;
}
export function decrypt(el, dur = 750) {
  if (reduce || el._dec) return;
  const nodes = textNodes(el), orig = nodes.map((n) => n.nodeValue), total = orig.reduce((a, s) => a + s.length, 0);
  if (!total) return;
  el._dec = true;
  const t0 = performance.now();
  const step = (t) => {
    const p = Math.min(1, (t - t0) / dur), edge = p * 1.35 - 0.35;
    let k = 0;
    nodes.forEach((n, i) => {
      const s = orig[i]; let o = '';
      for (let j = 0; j < s.length; j++, k++) o += keep(s[j]) || k / total <= edge ? s[j] : rnd();
      n.nodeValue = o;
    });
    if (p < 1) requestAnimationFrame(step);
    else { nodes.forEach((n, i) => { n.nodeValue = orig[i]; }); el._dec = false; el._last = performance.now(); }
  };
  requestAnimationFrame(step);
}
// A brief flicker of a few letters, then back. Used on the big italic words.
export function glitch(el, every = 4200) {
  if (reduce) return;
  setInterval(() => {
    if (document.hidden || el._dec || !el.offsetParent) return;
    const r = el.getBoundingClientRect(); if (r.bottom < 0 || r.top > innerHeight) return;
    const nodes = textNodes(el), orig = nodes.map((n) => n.nodeValue);
    el._dec = true;
    let flips = 0;
    const flick = () => {
      nodes.forEach((n, i) => { n.nodeValue = [...orig[i]].map((c) => (!keep(c) && Math.random() < 0.18 ? rnd() : c)).join(''); });
      if (++flips < 3) setTimeout(flick, 45);
      else setTimeout(() => { nodes.forEach((n, i) => { n.nodeValue = orig[i]; }); el._dec = false; }, 60);
    };
    flick();
  }, every + Math.random() * 1500);
}
// Wires everything: headings decrypt when they scroll in (at most once every 8 s each),
// nav links decrypt on hover, and the returned function replays a page's headings when it opens.
export function textMotion() {
  const SEL = '.eb, h2, h3, .h3big, .ppoints b, .foot h5';
  const ok = (el) => !el.id && !el.querySelector('[id]') && !el.closest('.app-area, .ai-out, #pai-log, .env, [data-view=open], .gate');
  const els = [...document.querySelectorAll(SEL)].filter(ok);
  if (reduce) return () => {};
  const io = new IntersectionObserver((es) => es.forEach((e) => {
    if (e.isIntersecting && !(e.target._last > performance.now() - 8000)) decrypt(e.target, e.target.matches('h2, .h3big') ? 900 : 600);
  }), { threshold: 0.6 });
  els.forEach((el) => io.observe(el));
  document.querySelectorAll('.links a, .brand').forEach((a) => a.addEventListener('mouseenter', () => decrypt(a, 380)));
  document.querySelectorAll('.hero h1 em, .threads-copy h2 em, .phead h2 em').forEach((el, i) => glitch(el, 3800 + i * 700));
  return (view) => view.querySelectorAll(SEL).forEach((el) => { if (ok(el)) { el._last = 0; decrypt(el, el.matches('h2, .h3big') ? 900 : 600); } });
}
