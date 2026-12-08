// Hero canvas: a skewed 3D point lattice you can turn. A few points carry a small red error offset, and a red
// arrow from the origin marks one short lattice vector, standing in for a secret key. Illustration only.

const INK = '21, 20, 18';
const RED = '217, 68, 42';

// Basis vectors of the lattice: deliberately not orthogonal, so it reads as a lattice rather than a cube grid.
const B = [
  [1.0, 0.16, 0.1],
  [0.34, 1.0, -0.14],
  [-0.24, 0.3, 1.0],
];
const RANGE = [[-4, 4], [-4, 4], [-2, 2]];
const KEY = [1, -1, 0]; // coefficients of the highlighted short vector

function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };
}

const comb = (c) => [0, 1, 2].map((d) => c[0] * B[0][d] + c[1] * B[1][d] + c[2] * B[2][d]);

export function startLattice(canvas, { reduced }) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  // build points and neighbour edges once
  const r = rng(11);
  const pts = [], idx = new Map();
  for (let i = RANGE[0][0]; i <= RANGE[0][1]; i++)
    for (let j = RANGE[1][0]; j <= RANGE[1][1]; j++)
      for (let k = RANGE[2][0]; k <= RANGE[2][1]; k++) {
        const p = comb([i, j, k]);
        const noisy = r() < 0.1 && !(i === 0 && j === 0 && k === 0);
        const e = noisy ? [(r() - 0.5) * 0.7, (r() - 0.5) * 0.7, (r() - 0.5) * 0.7] : null;
        idx.set(`${i},${j},${k}`, pts.length);
        pts.push({ p, e, c: [i, j, k] });
      }
  const edges = [];
  for (const [n, q] of pts.entries()) {
    const [i, j, k] = q.c;
    for (const [di, dj, dk] of [[1, 0, 0], [0, 1, 0], [0, 0, 1]]) {
      const m = idx.get(`${i + di},${j + dj},${k + dk}`);
      if (m !== undefined) edges.push([n, m]);
    }
  }
  const origin = idx.get('0,0,0');
  const keyEnd = comb(KEY);

  let yaw = -0.62, pitch = 0.42, vy = 0, vp = 0;
  let w = 0, h = 0, dpr = 1, scale = 1;
  let dragging = false, lx = 0, ly = 0, raf = 0, last = 0, visible = true;
  const proj = new Float32Array(pts.length * 3);

  function project(v, out, o) {
    const cy = Math.cos(yaw), sy = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch);
    const x1 = v[0] * cy + v[2] * sy, z1 = -v[0] * sy + v[2] * cy;
    const y2 = v[1] * cp - z1 * sp, z2 = v[1] * sp + z1 * cp;
    const f = 9 / (9 + z2);
    out[o] = w / 2 + x1 * scale * f;
    out[o + 1] = h / 2 + y2 * scale * f;
    out[o + 2] = z2;
  }

  const tmp = new Float32Array(3);
  function pt(v) { project(v, tmp, 0); return [tmp[0], tmp[1], tmp[2]]; }

  function draw() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    for (let n = 0; n < pts.length; n++) project(pts[n].p, proj, n * 3);

    // edges in three depth bands, far ones lighter
    const bands = [[], [], []];
    for (const [a, b] of edges) {
      const z = (proj[a * 3 + 2] + proj[b * 3 + 2]) / 2;
      bands[z > 1.6 ? 0 : z > -1.6 ? 1 : 2].push(a, b);
    }
    const ba = [0.07, 0.16, 0.3];
    ctx.lineWidth = 0.7;
    bands.forEach((list, bi) => {
      ctx.strokeStyle = `rgba(${INK}, ${ba[bi]})`;
      ctx.beginPath();
      for (let q = 0; q < list.length; q += 2) {
        ctx.moveTo(proj[list[q] * 3], proj[list[q] * 3 + 1]);
        ctx.lineTo(proj[list[q + 1] * 3], proj[list[q + 1] * 3 + 1]);
      }
      ctx.stroke();
    });

    // points
    for (let n = 0; n < pts.length; n++) {
      const z = proj[n * 3 + 2];
      const t = Math.max(0, Math.min(1, (3 - z) / 6));
      ctx.fillStyle = `rgba(${INK}, ${0.3 + t * 0.6})`;
      ctx.beginPath(); ctx.arc(proj[n * 3], proj[n * 3 + 1], 0.9 + t * 1.5, 0, Math.PI * 2); ctx.fill();
    }

    // small error offsets on a few points
    ctx.strokeStyle = `rgba(${RED}, 0.75)`; ctx.fillStyle = `rgb(${RED})`; ctx.lineWidth = 1;
    for (let n = 0; n < pts.length; n++) {
      const q = pts[n];
      if (!q.e) continue;
      const [ex, ey] = pt([q.p[0] + q.e[0], q.p[1] + q.e[1], q.p[2] + q.e[2]]);
      ctx.beginPath(); ctx.moveTo(proj[n * 3], proj[n * 3 + 1]); ctx.lineTo(ex, ey); ctx.stroke();
      ctx.beginPath(); ctx.arc(ex, ey, 2.2, 0, Math.PI * 2); ctx.fill();
    }

    // origin and the short key vector
    const ox = proj[origin * 3], oy = proj[origin * 3 + 1];
    const [kx, ky] = pt(keyEnd);
    ctx.strokeStyle = `rgb(${RED})`; ctx.lineWidth = 2.6;
    ctx.beginPath(); ctx.moveTo(ox, oy); ctx.lineTo(kx, ky); ctx.stroke();
    const ang = Math.atan2(ky - oy, kx - ox);
    ctx.fillStyle = `rgb(${RED})`;
    ctx.beginPath();
    ctx.moveTo(kx, ky);
    ctx.lineTo(kx - Math.cos(ang - 0.4) * 10, ky - Math.sin(ang - 0.4) * 10);
    ctx.lineTo(kx - Math.cos(ang + 0.4) * 10, ky - Math.sin(ang + 0.4) * 10);
    ctx.closePath(); ctx.fill();
    ctx.beginPath(); ctx.arc(ox, oy, 3.2, 0, Math.PI * 2); ctx.fill();
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.arc(ox, oy, 7, 0, Math.PI * 2); ctx.stroke();
    ctx.beginPath(); ctx.arc(ox, oy, 13, 0, Math.PI * 2); ctx.strokeStyle = `rgba(${RED}, 0.35)`; ctx.stroke();

    // label on a paper chip so it stays readable over the lines
    const label = 'your key: a short vector';
    ctx.font = `400 ${w < 420 ? 11 : 12.5}px "JetBrains Mono", ui-monospace, monospace`;
    const tw = ctx.measureText(label).width;
    // on the far side of the arrow head from the origin, kept inside the canvas
    let lx0 = kx >= ox ? kx + 12 : kx - tw - 12;
    let ly0 = ky >= oy ? ky + 18 : ky - 12;
    lx0 = Math.max(6, Math.min(w - tw - 6, lx0));
    ly0 = Math.max(16, Math.min(h - 8, ly0));
    ctx.fillStyle = 'rgba(242, 238, 229, 0.92)';
    ctx.fillRect(lx0 - 5, ly0 - 12, tw + 10, 20);
    ctx.fillStyle = `rgb(${INK})`;
    ctx.fillText(label, lx0, ly0 + 2);
  }

  function frame(now) {
    const dt = Math.min(0.05, (now - (last || now)) / 1000);
    last = now;
    if (!dragging) {
      yaw += vy; pitch += vp;
      vy *= 0.92; vp *= 0.92;
      if (!reduced) yaw += 0.12 * dt;
    }
    pitch = Math.max(-1.2, Math.min(1.2, pitch));
    draw();
    const moving = dragging || !reduced || Math.abs(vy) > 1e-4 || Math.abs(vp) > 1e-4;
    raf = visible && !document.hidden && moving ? requestAnimationFrame(frame) : 0;
  }
  function kick() { if (!raf && visible && !document.hidden) { last = 0; raf = requestAnimationFrame(frame); } }

  function resize() {
    const rect = canvas.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = rect.width; h = rect.height;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    scale = Math.min(w, h) / 12.5;
    draw();
  }

  canvas.addEventListener('pointerdown', (e) => {
    dragging = true; lx = e.clientX; ly = e.clientY; vy = vp = 0;
    try { canvas.setPointerCapture(e.pointerId); } catch { /* synthetic or already released pointer */ }
    kick();
  });
  canvas.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    const dx = (e.clientX - lx) * 0.008, dy = (e.clientY - ly) * 0.008;
    yaw += dx; pitch += dy; vy = dx; vp = dy;
    lx = e.clientX; ly = e.clientY;
  });
  const end = () => { dragging = false; kick(); };
  canvas.addEventListener('pointerup', end);
  canvas.addEventListener('pointercancel', end);
  canvas.addEventListener('keydown', (e) => {
    const step = 0.12;
    const map = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] };
    if (!map[e.key]) return;
    e.preventDefault();
    yaw += map[e.key][0]; pitch += map[e.key][1];
    if (reduced) draw(); else kick();
  });

  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver((entries) => {
    visible = entries[entries.length - 1].isIntersecting;
    if (visible) kick();
  }).observe(canvas);
  document.addEventListener('visibilitychange', kick);
  if (document.fonts) document.fonts.ready.then(draw);
  resize();
  kick();
}
