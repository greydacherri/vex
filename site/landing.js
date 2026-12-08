// Vex landing page. Plain ES modules, no network requests: numbers come from the app's generated proof.js and
// the ML-DSA module's constants, never typed by hand here.
import { PROOF } from '../chain/app/proof.js';
import { SIG_BYTES } from '../chain/app/lib/mldsa.js';
import { startThreads } from './threads.js';
import { startLattice } from './lattice.js';
import { setupScramble } from './scramble.js';

const $ = (id) => document.getElementById(id);
const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const fmt = (n) => Number(n).toLocaleString('en-US');

// ------------------------------------------------------------------ facts from PROOF

function fillFacts() {
  const set = (key, text) => {
    const el = document.querySelector(`[data-fact="${key}"]`);
    if (!el) return;
    if (text) el.textContent = text;
    else el.closest('.fact').remove(); // a value missing from PROOF is left out, not invented
  };
  set('sig', fmt(SIG_BYTES));

  const transfer = PROOF.gasV2.find((g) => g.label === 'execute TransferETH');
  const millions = transfer ? `${(Number(transfer.tx) / 1e6).toFixed(2)}M` : '';
  set('gas', millions);
  if (transfer) $('cmp-gas').textContent = `High: about ${millions} gas per ETH transfer`;

  const fin = PROOF.gasV2.find((g) => /finalizeRecovery/.test(g.label));
  const hours = fin && fin.label.match(/after (\d+) h/);
  set('delay', hours ? `${hours[1]} h` : '');

  // Mainnets share one set of addresses: one line for all of them, the addresses below with a copy button.
  // Testnets keep their own line. The local anvil reference is in the docs, not a network you can use.
  const list = $('networks');
  const item = (title, detail) => {
    const li = document.createElement('li');
    const name = document.createElement('b');
    name.textContent = title;
    const st = document.createElement('span');
    st.textContent = detail;
    li.append(name, st);
    list.append(li);
  };
  const isMain = (n) => /mainnet, not audited/.test(n.name);
  const mains = PROOF.networks.filter((n) => isMain(n) && n.deployed);
  const same = mains.length > 0 && mains.every((n) => n.factoryV2 === mains[0].factoryV2 && n.factory === mains[0].factory);
  if (mains.length) item(mains.map((n) => n.name.replace(/ \(mainnet, not audited\)/, '')).join(' · '), same ? 'same addresses on every network' : `${mains.length} networks`);
  for (const n of PROOF.networks) {
    if (n.chainId === 31337 || (isMain(n) && n.deployed)) continue;
    item(n.name, n.deployed ? `testnet · factory ${n.factoryV2 || n.factory}` : 'not deployed yet');
  }
  if (!same) return;
  const c = mains[0];
  const box = $('contracts');
  for (const [label, addr] of [['Vault factory (V2)', c.factoryV2], ['ML-DSA-65 verifier', c.mlDsaVerifier], ['Vault factory (stage 1)', c.factory], ['WOTS+ verifier', c.verifier]]) {
    if (!addr) continue;
    const li = document.createElement('li');
    const k = document.createElement('span');
    k.className = 'ck';
    k.textContent = label;
    const v = document.createElement('code');
    v.textContent = addr;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'copy';
    b.textContent = 'Copy';
    b.setAttribute('aria-label', `Copy the ${label} address`);
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(addr); b.textContent = 'Copied'; } catch { b.textContent = 'Select it'; }
      setTimeout(() => { b.textContent = 'Copy'; }, 1400);
    });
    li.append(k, v, b);
    box.append(li);
  }
}

// ------------------------------------------------------------------ exposure illustration

function fillExposedKey() {
  const el = $('exposed-key');
  if (!el) return;
  const b = new Uint8Array(64);
  crypto.getRandomValues(b);
  const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const mark = document.createElement('mark');
  mark.textContent = '04' + h;
  el.append(mark);
}

// ------------------------------------------------------------------ nav: mark the section in view

function trackNav() {
  const links = [...document.querySelectorAll('.links a[href^="#"]')];
  const targets = links.map((a) => document.querySelector(a.getAttribute('href'))).filter(Boolean);
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      for (const a of links) {
        const here = a.getAttribute('href') === `#${e.target.id}`;
        a.classList.toggle('is-here', here);
        if (here) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
      }
    }
  }, { rootMargin: '-45% 0px -50% 0px' });
  targets.forEach((t) => io.observe(t));
}

// ------------------------------------------------------------------ demo, loaded when it comes near

function lazyDemo() {
  const section = $('how');
  let started = false;
  const go = async () => {
    if (started) return;
    started = true;
    try {
      const { startDemo } = await import('./demo.js');
      startDemo({
        input: $('demo-input'), meta: $('demo-meta'), digestOut: $('demo-digest'), sigOut: $('demo-sig'),
        sigLabel: $('demo-sig-k'), verifyOut: $('demo-verify'),
        steps: [...document.querySelectorAll('.pipe-step')], reduced,
      });
    } catch (e) {
      $('demo-meta').textContent = `The demo could not start in this browser (${e && e.message ? e.message : e}).`;
    }
  };
  new IntersectionObserver((entries, io) => {
    if (entries.some((e) => e.isIntersecting)) { io.disconnect(); go(); }
  }, { rootMargin: '600px 0px' }).observe(section);
  $('demo-input').addEventListener('focus', go, { once: true });
}

fillFacts();
fillExposedKey();
setupScramble(document.querySelectorAll('[data-scramble]'), { reduced });
startThreads($('threads'), { reduced });
startLattice($('lattice'), { reduced });
trackNav();
lazyDemo();
