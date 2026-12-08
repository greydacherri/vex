// Background canvas: a faint woven texture with short threads drifting across it, each ending in a red dot.
// Decorative only (aria-hidden). Static when reduced motion is requested; paused while the tab is hidden.

const RED = '217, 68, 42';
const INK = '21, 20, 18';

// Small seeded PRNG so the woven layer looks the same on every resize.
function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function startThreads(canvas, { reduced }) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const weave = document.createElement('canvas');
  const wctx = weave.getContext('2d');
  let w = 0, h = 0, dpr = 1, threads = [], raf = 0, last = 0;

  function makeWeave() {
    weave.width = canvas.width; weave.height = canvas.height;
    wctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const r = rng(7);
    const n = Math.round((w * h) / 1500);
    wctx.lineWidth = 0.6;
    for (let i = 0; i < n; i++) {
      // two loose families of direction, like warp and weft that never quite line up
      const fam = r() < 0.62;
      const a = fam ? (-0.22 + r() * 0.3) : (0.35 + r() * 0.5);
      const len = 120 + r() * 520;
      const x = r() * (w + 200) - 100, y = r() * (h + 200) - 100;
      wctx.strokeStyle = `rgba(${INK}, ${0.025 + r() * 0.05})`;
      wctx.beginPath();
      wctx.moveTo(x, y);
      wctx.lineTo(x + Math.cos(a) * len, y + Math.sin(a) * len);
      wctx.stroke();
    }
  }

  function makeThreads() {
    const r = Math.random;
    const n = Math.max(18, Math.round((w * h) / 15000));
    threads = Array.from({ length: n }, () => {
      const a = r() < 0.7 ? (-0.35 + r() * 0.45) : (0.25 + r() * 0.6);
      return {
        x: r() * w, y: r() * h, a,
        len: 30 + r() * 90,
        v: 3 + r() * 9,
        red: r() < 0.62,
        ring: r() < 0.06,
        alpha: 0.35 + r() * 0.45,
      };
    });
  }

  function resize() {
    const nw = window.innerWidth, nh = window.innerHeight;
    // mobile browsers resize the viewport while the address bar slides; keep the threads where they are
    if (threads.length && nw === w && nh <= h) return;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = nw; h = nh;
    canvas.style.height = `${h}px`;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    makeWeave();
    makeThreads();
    draw();
  }

  function draw() {
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(weave, 0, 0);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    for (const t of threads) {
      const hx = t.x + Math.cos(t.a) * t.len, hy = t.y + Math.sin(t.a) * t.len;
      ctx.lineWidth = 0.9;
      ctx.strokeStyle = t.red ? `rgba(${RED}, ${t.alpha})` : `rgba(${INK}, ${t.alpha * 0.45})`;
      ctx.beginPath(); ctx.moveTo(t.x, t.y); ctx.lineTo(hx, hy); ctx.stroke();
      if (t.ring) {
        ctx.strokeStyle = `rgba(${RED}, ${t.alpha})`;
        ctx.beginPath(); ctx.arc(hx, hy, 4.5, 0, Math.PI * 2); ctx.stroke();
      } else {
        ctx.fillStyle = `rgba(${RED}, ${Math.min(1, t.alpha + 0.3)})`;
        ctx.beginPath(); ctx.arc(hx, hy, 1.9, 0, Math.PI * 2); ctx.fill();
      }
    }
  }

  function step(now) {
    const dt = Math.min(0.05, (now - (last || now)) / 1000);
    last = now;
    for (const t of threads) {
      t.x += Math.cos(t.a) * t.v * dt;
      t.y += Math.sin(t.a) * t.v * dt;
      if (t.x > w + 20 || t.y > h + 20 || t.y < -t.len - 20) {
        // re-enter from the left edge at a random height
        t.x = -t.len - Math.random() * 60;
        t.y = Math.random() * h;
      }
    }
    draw();
    raf = requestAnimationFrame(step);
  }

  function play() { if (!reduced && !raf) { last = 0; raf = requestAnimationFrame(step); } }
  function pause() { cancelAnimationFrame(raf); raf = 0; }

  let rt = 0;
  window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(resize, 120); });
  document.addEventListener('visibilitychange', () => (document.hidden ? pause() : play()));
  resize();
  play();
}
