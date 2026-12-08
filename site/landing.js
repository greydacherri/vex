// Vex landing page. Plain ES modules; the only network request is data/ca.json on this same site (the contract
// address, set from the admin panel). The motion comes from site/motion.js (adapted
// from Quantaquill, MIT); the numbers come from the app's generated proof.js and the ML-DSA module, never typed
// by hand here; the signatures shown are real ones, made in this page with a throwaway key.
import { PROOF } from '../chain/app/proof.js';
import { keygen, sign, verify, SIG_BYTES, PK_BYTES } from '../chain/app/lib/mldsa.js';
import { keccak_256 } from '../chain/app/vendor/noble-hashes/sha3.js';
import * as M from './motion.js';

const $ = (s) => document.querySelector(s);
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const fmt = (n) => Number(n).toLocaleString('en-US');
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const enc = new TextEncoder();

// ------------------------------------------------------------------ a throwaway ML-DSA-65 key for this visit

const seed = rand(32);
const { pk, sk } = keygen(seed);
seed.fill(0);
let nonce = 0;
function signText(text) {
  const digest = keccak_256(enc.encode(text));
  const t0 = performance.now();
  const sig = sign(sk, digest);
  return { digest, sig, ms: Math.max(1, Math.round(performance.now() - t0)), ok: verify(pk, digest, sig) };
}

// ------------------------------------------------------------------ facts from PROOF

function fillFacts() {
  const set = (key, text, count) => {
    const el = document.querySelector(`[data-fact="${key}"]`);
    if (!el) return;
    if (!text) { el.closest('.fact').remove(); return; } // a value missing from PROOF is left out, not invented
    el.textContent = text;
    if (count) el.dataset.count = count;
  };
  set('sig', fmt(SIG_BYTES), SIG_BYTES);

  const transfer = PROOF.gasV2.find((g) => g.label === 'execute TransferETH');
  const millions = transfer ? `${(Number(transfer.tx) / 1e6).toFixed(2)}M` : '';
  set('gas', millions);
  if (transfer) $('#cmp-gas').textContent = `High: about ${millions} gas per ETH transfer`;

  const fin = PROOF.gasV2.find((g) => /finalizeRecovery/.test(g.label));
  const hours = fin && fin.label.match(/after (\d+) h/);
  set('delay', hours ? `${hours[1]} h` : '');

  // Mainnets share one set of addresses, so they are listed once as a group with the addresses below them;
  // testnets keep their own line. The local anvil reference is in the docs, not a network you can use.
  const list = $('#networks');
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
  if (same) {
    const c = mains[0];
    const box = $('#contracts');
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
}

// ------------------------------------------------------------------ contract address (set from the admin panel)

const CA_NETWORKS = { 4663: ["Robinhood Chain", "https://robinhoodchain.blockscout.com"], 1: ["Ethereum", "https://etherscan.io"], 8453: ["Base", "https://basescan.org"], 42161: ["Arbitrum", "https://arbiscan.io"], 10: ["Optimism", "https://optimistic.etherscan.io"], 56: ["BNB Chain", "https://bscscan.com"], 137: ["Polygon", "https://polygonscan.com"] };
async function caSlot() {
  const slot = $(".ca-slot");
  if (!slot) return;
  let ca;
  try {
    const r = await fetch("data/ca.json", { cache: "no-store" });
    if (!r.ok) return;
    ca = await r.json();
  } catch { return; }
  if (!ca || !/^0x[0-9a-fA-F]{40}$/.test(ca.address || "") || !CA_NETWORKS[ca.chainId]) return;
  const [netName, explorer] = CA_NETWORKS[ca.chainId];
  const addr = ca.address;
  slot.classList.add("is-live");
  slot.setAttribute("aria-label", "Contract address on " + netName);
  const v = slot.querySelector(".ca-slot-v");
  const code = document.createElement("a");
  code.className = "ca-slot-addr";
  code.href = explorer + "/address/" + addr;
  code.target = "_blank";
  code.rel = "noopener";
  code.textContent = addr;
  code.title = "Open on " + netName;
  const net = document.createElement("span");
  net.className = "ca-slot-net";
  net.textContent = netName;
  const b = document.createElement("button");
  b.type = "button";
  b.className = "ca-slot-copy";
  b.textContent = "Copy";
  b.setAttribute("aria-label", "Copy the contract address");
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(addr); b.textContent = "Copied ✓"; } catch { b.textContent = "Select it"; }
    setTimeout(() => { b.textContent = "Copy"; }, 1400);
  });
  v.replaceWith(net, code, b);
}

// ------------------------------------------------------------------ live demo: what the chain sees

let setPipe = () => {};
let liveTimer = 0;
function live() {
  const text = $('#live-in').value.trim();
  if (!text) { $('#live-out').textContent = ''; $('#live-meta').textContent = 'Type an action above to sign it.'; return; }
  const r = signText(text);
  $('#live-out').textContent = '0x' + hex(r.sig).slice(0, 600);
  $('#live-meta').textContent = `${fmt(r.sig.length)} bytes · signed in ${r.ms} ms · ${r.ok ? 'valid, checked with the same ML-DSA-65 verify the vault runs against your ' + fmt(PK_BYTES) + '-byte public key' : 'not valid'}`;
  setPipe(text, r.sig);
}

// ------------------------------------------------------------------ the attack, side by side

let attacking = false;
const FORGED = 'Transfer everything to 0xA77A…C4E2';
function laneNew() {
  const r = signText(`vex-lane-${nonce++}`);
  $('#lane-new .cipher').textContent = hex(r.sig.subarray(0, 330));
}
function laneOld() {
  // an exposed secp256k1 public key, as it can be read back from any signature the wallet ever made
  const key = '04' + hex(rand(64));
  $('#lane-old .cipher').textContent = ('public key, read from tx 0x' + hex(rand(6)) + '…\n' + key + '\n').repeat(4).slice(0, 640);
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function runAttack() {
  if (attacking) return;
  attacking = true;
  const btn = $('#attack-run');
  btn.disabled = true;
  laneOld();
  const oldL = $('#lane-old'), newL = $('#lane-new');
  oldL.classList.remove('broken'); newL.classList.remove('held');
  const vo = oldL.querySelector('.verdict'), vn = newL.querySelector('.verdict');
  const steps = ['Reading the public key from a past signature', "Running Shor's algorithm on the key", 'Private key recovered', 'Signing as the owner'];
  for (let i = 0; i < steps.length; i++) {
    vo.textContent = steps[i] + '…';
    vn.textContent = i < 2 ? 'Same attack, same chain…' : 'No structure to exploit…';
    await wait(reduced ? 0 : 700);
  }
  const cipher = oldL.querySelector('.cipher'), before = cipher.textContent;
  for (let i = 0; i <= 24; i++) {
    const keep = Math.floor(before.length * (1 - i / 24));
    const plain = document.createElement('span');
    plain.className = 'plain';
    plain.textContent = i === 24 ? FORGED : FORGED.slice(0, Math.ceil(FORGED.length * i / 24));
    cipher.replaceChildren(plain, i === 24 ? '' : '\n' + before.slice(0, keep));
    $('#lane-new .cipher').textContent = hex(rand(165));
    if (!reduced) await wait(45);
  }
  laneNew();
  vo.textContent = 'Broken · funds can be moved';
  oldL.classList.add('broken');
  vn.textContent = 'Still safe · no known quantum attack';
  newL.classList.add('held');
  attacking = false;
  btn.disabled = false;
  btn.textContent = 'Run it again';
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
        a.classList.toggle('on', here);
        if (here) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
      }
    }
  }, { rootMargin: '-45% 0px -50% 0px' });
  targets.forEach((t) => io.observe(t));
}

// ------------------------------------------------------------------ start

fillFacts();
M.weave($('#drift'));
M.lattice($('#lattice'), { dims: [9, 9, 9], signals: 34, fill: 1.05, edgeAlpha: 0.2, dot: 0.9 });
M.lattice($('#threads'), { dims: [34, 9, 7], signals: 170, wide: true, fill: 1.15, spin: 0.0009, tilt: -0.62, edgeAlpha: 0.26, dot: 0.7, lineWidth: 0.8, wave: true, noDrag: true, label: 'your key' });
setPipe = M.pipeline($('#pipe'));
live();
$('#live-in').addEventListener('input', () => { clearTimeout(liveTimer); liveTimer = setTimeout(live, 90); });
laneOld(); laneNew();
M.marquee($('#mq'), hex(signText('marquee').sig.subarray(0, 144)));
M.reveal();
M.counters();
M.textMotion();
$('#attack-run').addEventListener('click', runAttack);
M.onVisible($('#attack .duel'), runAttack);
// the ML-DSA lane keeps changing while idle, so it never looks static
setInterval(() => { if (!attacking && !document.hidden) laneNew(); }, 1800);
trackNav();
caSlot();
