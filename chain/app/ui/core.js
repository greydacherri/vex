// Shared UI state and helpers. DOM is built with h(); untrusted text only ever goes to textContent.
import { CHAINS } from '../config.js';
import * as wallet from '../lib/wallet.js';
import { sealKit } from '../lib/kit.js';
import { prepareAction, actionFailure, simulate, waitReceipt, predictVault, hasCode, readVault, kitFilename, keyId, decodeRevert } from '../lib/vault.js';
import { SigningLock } from '../lib/signlock.js';
import { encodeCreate } from '../lib/abi.js';
import { bytesToHex, leavesLeft } from '../lib/signer.js';
import { toChecksumAddress, sameAddress, parseDecimals } from '../lib/units.js';

export const state = {
  chainId: null,
  account: null,
  // { kit, key, password, sealed, retired: string|null, vaultInfo }
  session: null,
  listeners: new Set(),
};

export const chain = () => CHAINS[state.chainId];
/** Shown when the vault has used a leaf at or above this kit's next leaf: a newer kit file exists. */
export const STALE_KIT = (highest, next) => `This is not your newest kit file: the vault has already used leaf ${highest}, `
  + `but this kit's next leaf is ${next}. Open the kit file with the highest leaf number in its name. `
  + 'This app still signs only above the highest used leaf, but only the newest kit records every leaf you revealed.';
export const isStaleKit = (kit, highestUsed) => Number.isInteger(highestUsed) && highestUsed >= kit.nextLeaf;

/** The selected network as predictVault wants it: {chainId, factory, verifier, ...}. */
export const net = () => ({ ...CHAINS[state.chainId], chainId: state.chainId });
export const rpcUrl = () => chain().rpc;
export const emit = () => state.listeners.forEach((f) => f());

// ----------------------------------------------------------------- DOM

export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'text') el.textContent = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}

export const note = (kind, text) => h('div', { class: `note ${kind}`, text });
export const short = (a) => `${a.slice(0, 8)}…${a.slice(-6)}`;
export const cs = (a) => toChecksumAddress(a);
export const errText = (e) => (e && e.message ? e.message : String(e));

export function explorerLink(kind, value) {
  const ex = chain().explorer;
  if (!ex) return h('code', { text: value });
  return h('a', { href: `${ex}/${kind}/${value}`, target: '_blank', rel: 'noreferrer noopener', class: 'mono', text: value });
}

/** A labelled step box; returns { box, body, status(kind, text) }. */
export function stepBox(no, title, lead) {
  const statusEl = h('div');
  const body = h('div');
  const box = h('div', { class: 'box' }, h('span', { class: 'step-no', text: no }), h('h3', { text: title }),
    lead ? h('p', { class: 'lead', text: lead }) : null, body, statusEl);
  return {
    box, body,
    status(kind, text) { statusEl.replaceChildren(kind ? note(kind, text) : ''); },
  };
}

export function waitClick(btn) {
  return new Promise((res) => btn.addEventListener('click', () => res(), { once: true }));
}

/** Show a progress bar element; returns { el, set(fraction) }. */
export function progressBar() {
  const i = h('i');
  return { el: h('div', { class: 'bar' }, i), set: (f) => { i.style.width = `${Math.round(f * 100)}%`; } };
}

// ----------------------------------------------------------------- key derivation in a worker

export function deriveInWorker(seed, onProgress) {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('../lib/derive-worker.js', import.meta.url), { type: 'module' });
    w.onmessage = (ev) => {
      const m = ev.data;
      if (m.progress !== undefined) onProgress?.(m.progress);
      else if (m.key) { w.terminate(); resolve(m.key); } else { w.terminate(); reject(new Error(m.error || 'derive failed')); }
    };
    w.onerror = (e) => { w.terminate(); reject(new Error(e.message || 'worker error')); };
    w.postMessage({ seed });
  });
}

// ----------------------------------------------------------------- kit files

export { kitFilename }; // name carries the key id: see lib/vault.js

/** One signing flow at a time across all screens (see lib/signlock.js). */
export const signingLock = new SigningLock();

function downloadText(text, filename) {
  const url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain' }));
  const a = h('a', { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

/**
 * Renders a "save this kit" step into `parent` and resolves once the user has downloaded it
 * (or copied it and ticked that it is saved). Nothing that depends on the kit is broadcast before.
 */
export function saveKitStep(parent, { text, filename, title, lead }) {
  return new Promise((resolve) => {
    const s = stepBox('SAVE', title, lead);
    const done = () => { s.box.classList.add('done'); resolve(); };
    const dl = h('button', { class: 'pill', type: 'button', text: `Download ${filename}` });
    const ta = h('textarea', { readonly: true, rows: 3 });
    ta.value = text;
    const copy = h('button', { class: 'pill ghost sm', type: 'button', text: 'Copy text instead' });
    const tick = h('input', { type: 'checkbox' });
    const tickL = h('label', { class: 'radio' }, tick, 'I copied it somewhere safe');
    tickL.hidden = true;
    dl.addEventListener('click', () => { downloadText(text, filename); s.status('ok', 'Downloaded. Keep it with your other backups.'); done(); });
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(text); tickL.hidden = false; s.status('info', 'Copied. Paste it into a file before you continue.'); } catch (e) { s.status('bad', errText(e)); }
    });
    tick.addEventListener('change', () => { if (tick.checked) done(); });
    s.body.append(h('div', { class: 'btns' }, dl, copy), tickL, h('label', { text: 'Sealed kit (VX1)' }), ta);
    s.box.classList.add('hot');
    parent.append(s.box);
  });
}

// ----------------------------------------------------------------- wallet

export async function ensureAccount() {
  if (!state.account) { state.account = await wallet.connect(); emit(); }
  return state.account;
}

/**
 * Simulate signed calldata through the wallet's node, never the configured RPC. The nonce a signature was made
 * for comes from the configured RPC; a lying RPC could hand out a future nonce and keep the signature to replay
 * later. Here the signature is checked against an independent node before it goes anywhere, and the configured
 * RPC never sees it. A stale or future-nonce signature reverts with InvalidSignature and is not sent.
 */
export async function simulateSigned(tx) {
  try {
    await wallet.walletCall(state.chainId, tx);
  } catch (e) {
    const d = e && e.data;
    const why = decodeRevert(typeof d === 'string' ? d : d && (d.data ?? (d.originalError && d.originalError.data)));
    if (why) throw new Error(`Transaction would revert (checked by your wallet's node): ${why}`);
    throw e;
  }
}

/**
 * The token's decimals as the wallet's node reports them must equal `decimals` (read from the configured RPC):
 * the amount that gets signed is computed from them, so a lying RPC could otherwise turn "1" into 1000 tokens.
 */
export async function confirmDecimals(token, decimals) {
  let other;
  try {
    other = parseDecimals(await wallet.walletCall(state.chainId, { to: token, data: '0x313ce567' }));
  } catch (e) {
    throw new Error(`Could not check the token's decimals through your wallet (${errText(e)}). Not signing.`);
  }
  if (other !== decimals) {
    throw new Error(`The network RPC says this token has ${decimals} decimals but your wallet's node says ${other}. Not signing.`);
  }
}

/** Send through the wallet and wait for the receipt via the configured RPC. */
export async function sendAndWait(tx, s) {
  const from = await ensureAccount();
  s.status('info', 'Confirm the transaction in your wallet…');
  const hash = await wallet.sendTransaction(state.chainId, { from, ...tx });
  s.status('info', `Sent ${hash}. Waiting for the receipt…`);
  const r = await waitReceipt(rpcUrl(), hash);
  return { hash, receipt: r };
}

// ----------------------------------------------------------------- the signed-action pipeline

/**
 * confirm -> sign (digest checked against the vault, signature self-verified) -> re-seal and
 * save the kit with the leaf marked revealed -> simulate -> broadcast through the wallet.
 * `rows` is a list of [label, value] shown for confirmation. `extendKit` may add fields to the
 * updated kit before it is sealed (e.g. migratedTo). `beforeSend` (async, may throw) runs right before each broadcast
 * attempt, after the session checks. Resolves with the receipt, or null if cancelled.
 */
export async function runAction(parent, { kind, fields, rows, extendKit, beforeSend }) {
  const sess = state.session;
  const c = chain();
  // 1. explicit confirmation
  const conf = stepBox('CONFIRM', 'Check every line', 'Signing uses one one-time leaf of your key. It cannot be undone.');
  conf.box.classList.add('confirm', 'hot');
  conf.body.append(h('dl', {}, [
    ...rows,
    ['Network', `${c.name} (chain ${state.chainId})`],
    ['From vault', cs(sess.kit.vault)],
  ].flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { class: /^0x/.test(v) ? 'mono' : '', text: v })])));
  const go = h('button', { class: 'pill', type: 'button', text: 'Sign' });
  const cancel = h('button', { class: 'pill ghost', type: 'button', text: 'Cancel' });
  conf.body.append(h('div', { class: 'btns' }, go, cancel));
  parent.append(conf.box);
  const choice = await Promise.race([waitClick(go).then(() => true), waitClick(cancel).then(() => false)]);
  go.disabled = true; cancel.disabled = true;
  if (!choice) { conf.status('info', 'Cancelled. Nothing was signed.'); return null; }

  // 2. sign, under the signing lock: held from here until the updated kit is stored in the
  //    session, so no other flow can pick a leaf from the same (stale) kit meanwhile.
  let token;
  try {
    token = signingLock.acquire(sess);
    signingLock.check(token, state.session);
  } catch (e) {
    if (token) signingLock.release(token);
    conf.status('bad', errText(e)); return null;
  }
  let p; let kitAfter; let sealed;
  try {
    conf.status('info', 'Checking the digest with the vault and signing…');
    const kitNow = state.session.kit; // the current kit, read under the lock
    p = await prepareAction({ url: c.rpc, chainId: state.chainId, kit: kitNow, key: sess.key, kind, fields });
    kitAfter = extendKit ? extendKit(p.kitAfter) : p.kitAfter;
    sealed = await sealKit(kitAfter, sess.password);
    // From here the leaf counts as burned. Commit only if this flow still owns the lock and the
    // session, and nothing changed the kit since it was read.
    signingLock.check(token, state.session);
    if (sess.kit !== kitNow) throw new Error('The kit changed while signing. Nothing was recorded; start again.');
    sess.kit = kitAfter; sess.sealed = sealed;
    if (sess.info) { // show the spent leaf at once, without waiting for a refresh
      const next = Math.max(sess.info.nextLeaf ?? 0, kitAfter.nextLeaf);
      sess.info = { ...sess.info, nextLeaf: next, left: Math.min(sess.info.left, leavesLeft(kitAfter)) };
    }
  } catch (e) {
    conf.status('bad', errText(e)); return null;
  } finally {
    signingLock.release(token);
  }
  emit();
  conf.status('ok', `Signed with leaf ${p.leaf}${p.retry ? ' (re-send of the same action)' : ''}; signature verified locally.`);

  // 3. save before broadcast
  const kid = keyId(sess.key.pubSeed, sess.key.root).slice(2, 10);
  await saveKitStep(parent, {
    text: sealed, filename: kitFilename(kitAfter, sess.key),
    title: 'Save the updated kit before sending',
    lead: `Leaf ${p.leaf} is now spent. This kit records it so it is never used for anything else. Always open the kit file with the highest leaf number (key id ${kid} in the file name); keep older ones only as backups. Never delete a kit with a different key id.`,
  });

  // 4. broadcast
  const b = stepBox('SEND', 'Broadcast');
  const send = h('button', { class: 'pill', type: 'button', text: 'Send transaction' });
  b.body.append(h('div', { class: 'btns' }, send));
  b.box.classList.add('hot');
  parent.append(b.box);
  for (;;) {
    await waitClick(send);
    send.disabled = true;
    try {
      if (!parent.isConnected || state.session !== sess) {
        throw new Error('This vault is no longer the open one (closed, reopened or replaced). Not sending.');
      }
      const from = await ensureAccount();
      const tx = { to: sess.kit.vault, data: p.calldata };
      if (beforeSend) { b.status('info', 'Re-checking…'); await beforeSend(); }
      b.status('info', 'Simulating through your wallet…');
      await simulateSigned({ from, ...tx });
      const { hash, receipt } = await sendAndWait(tx, b);
      b.body.append(h('p', {}, 'Transaction: ', explorerLink('tx', hash)));
      b.box.classList.remove('hot');
      const failed = actionFailure(receipt, sess.kit.vault);
      if (failed) {
        // The vault burned the leaf and the nonce but the action itself did not happen. Nothing more to send:
        // fix the cause, then sign the action again (it uses the next leaf).
        b.status('bad', `Mined in block ${Number(receipt.blockNumber)}, but the action failed: ${failed}. Nothing was moved; leaf ${p.leaf} is spent. Fix the cause and sign the action again.`);
        return null;
      }
      b.status('ok', `Confirmed in block ${Number(receipt.blockNumber)}.`);
      return receipt;
    } catch (e) {
      b.status('bad', `${errText(e)} The leaf stays spent; re-sending is only possible for this exact action.`);
      send.disabled = false;
      send.textContent = 'Try sending again';
    }
  }
}

export const LOW_LEAVES = 32;
export const MIN_PASSWORD = 12;

/** Two password fields; get() returns the password or throws a user-facing error. */
export function passwordPair(label = 'Kit password') {
  const a = h('input', { type: 'password', autocomplete: 'new-password' });
  const b = h('input', { type: 'password', autocomplete: 'new-password' });
  return {
    el: h('div', {}, h('label', { text: `${label} (at least ${MIN_PASSWORD} characters)` }), a, h('label', { text: 'Repeat password' }), b),
    get() {
      if (a.value.length < MIN_PASSWORD) throw new Error(`Use at least ${MIN_PASSWORD} characters.`);
      if (a.value !== b.value) throw new Error('The two passwords differ.');
      return a.value;
    },
  };
}

/** Deploy the vault for `key` through the factory (wallet tx) and check it holds that key. */
export async function deployVault(expected, key, s) {
  const url = rpcUrl();
  const factory = chain().factory;
  const predicted = await predictVault(url, net(), key.pubSeed, key.root);
  if (!sameAddress(predicted, expected)) throw new Error(`The factory predicts ${predicted}, not ${expected}. Refusing to deploy.`);
  if (!(await hasCode(url, expected))) {
    await simulate(url, { from: await ensureAccount(), to: factory, data: encodeCreate(key.pubSeed, key.root) });
    await sendAndWait({ to: factory, data: encodeCreate(key.pubSeed, key.root) }, s);
  }
  const st = await readVault(url, expected);
  if (bytesToHex(st.root) !== bytesToHex(key.root) || bytesToHex(st.pubSeed) !== bytesToHex(key.pubSeed)) {
    throw new Error('The deployed vault does not hold this key.');
  }
  return st;
}
