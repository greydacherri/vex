// "What the chain sees": hash what the visitor types with keccak-256 and sign the digest with a throwaway
// ML-DSA-65 key, using the app's own modules. Nothing leaves the page; the key lives only in this closure.
import { keygen, sign, verify, SIG_BYTES, PK_BYTES } from '../chain/app/lib/mldsa.js';
import { keccak_256 } from '../chain/app/vendor/noble-hashes/sha3.js';

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fmt = (n) => n.toLocaleString('en-US');
const SHOW_HEX = 520; // characters of signature hex shown before the cut

export function startDemo({ input, meta, digestOut, sigOut, sigLabel, verifyOut, steps, reduced, onResult }) {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const { pk, sk } = keygen(seed);
  seed.fill(0);
  const enc = new TextEncoder();
  let timer = 0, flash = [];

  function busy() {
    if (reduced) return;
    flash.forEach(clearTimeout);
    steps.forEach((s) => s.classList.remove('is-busy'));
    flash = steps.map((s, i) => setTimeout(() => {
      steps.forEach((x) => x.classList.toggle('is-busy', x === s));
      if (i === steps.length - 1) flash.push(setTimeout(() => s.classList.remove('is-busy'), 260));
    }, i * 140));
  }

  function run() {
    const text = input.value.trim();
    if (!text) {
      digestOut.textContent = '';
      sigOut.textContent = '';
      verifyOut.textContent = '';
      meta.textContent = 'Type an action above to sign it.';
      return;
    }
    const t0 = performance.now();
    const digest = keccak_256(enc.encode(text));
    const sig = sign(sk, digest);
    const ms = Math.max(1, Math.round(performance.now() - t0));
    const ok = verify(pk, digest, sig);
    const sh = hex(sig);
    digestOut.textContent = '0x' + hex(digest);
    sigOut.textContent = '0x' + sh.slice(0, SHOW_HEX) + '…';
    sigLabel.textContent = `ML-DSA-65 signature · ${fmt(sig.length)} bytes`;
    verifyOut.replaceChildren();
    const b = document.createElement('span');
    b.className = ok ? 'ok' : '';
    b.textContent = ok ? 'Valid.' : 'Not valid.';
    verifyOut.append(b, ` Checked here with ML-DSA-65 verify, the same check the vault runs on-chain against your ${fmt(PK_BYTES)}-byte public key.`);
    meta.textContent = `${fmt(SIG_BYTES)} bytes · signed in ${ms} ms · a real signature, made in your browser`;
    if (onResult) onResult({ text, digest: hex(digest), sig: sh });
    busy();
  }

  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(run, 180); });
  run();
}
