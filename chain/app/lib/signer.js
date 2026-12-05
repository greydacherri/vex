// One-time-leaf bookkeeping for a key kit. Pure functions: no network, no DOM.
//
// Rule: a leaf is burned as soon as its signature leaves the browser, whether or not the
// transaction lands. The kit therefore records every revealed leaf and the digest it signed;
// a revealed leaf may only ever sign that same digest again (a re-send), never another one.
import { sign, verify, LEAVES } from './wots.js';

export const LAST_LEAF = LEAVES - 1; // 1023: reserved for RotateKey
export const ROTATE_KEY = 2;

export class LeafReuseError extends Error {
  constructor(msg) { super(msg); this.name = 'LeafReuseError'; }
}
export class LeafExhaustedError extends Error {
  constructor(msg) { super(msg); this.name = 'LeafExhaustedError'; }
}
export class KitInvalidError extends Error {
  constructor(msg) { super(msg); this.name = 'KitInvalidError'; }
}

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const isLeaf = (n) => Number.isInteger(n) && n >= 0 && n <= LAST_LEAF;
const maxRevealed = (kit) => kit.revealed.reduce((m, l) => Math.max(m, l), -1);
const normHex = (h) => String(h).toLowerCase();

export function bytesToHex(u) {
  return '0x' + Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(h, len) {
  const s = String(h).replace(/^0x/, '');
  if (!/^[0-9a-fA-F]*$/.test(s) || (len !== undefined && s.length !== len * 2) || s.length % 2) {
    throw new TypeError('bad hex');
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** Lowest leaf any new signature may use: never at or below a revealed leaf. */
function floorLeaf(kit) {
  return Math.max(kit.nextLeaf, maxRevealed(kit) + 1);
}

/**
 * Smallest leaf >= max(kit.nextLeaf, max(kit.revealed)+1) that the vault has not used.
 * Leaf 1023 is only returned when `opts.kind` is RotateKey (2).
 */
export async function nextLeaf(kit, onchainUsed, opts = {}) {
  const rotating = opts.kind === ROTATE_KEY;
  const limit = rotating ? LAST_LEAF : LAST_LEAF - 1;
  for (let l = floorLeaf(kit); l <= limit; l++) {
    if (!(await onchainUsed(l))) return l;
  }
  throw new LeafExhaustedError(rotating
    ? 'No unused leaf is left in this key.'
    : 'Only the last leaf is left and it can only rotate the key. Rotate now.');
}

/** A revealed leaf whose stored digest equals `digestHex` and that the vault has not used yet. */
export async function findRetryLeaf(kit, digestHex, onchainUsed) {
  const want = normHex(digestHex);
  for (const l of [...kit.revealed].sort((a, b) => a - b)) {
    const d = kit.revealedDigests[l];
    if (d && normHex(d) === want && !(await onchainUsed(l))) return l;
  }
  return null;
}

/** Throws unless `leaf` may sign `digestHex` for action `kind`. */
export function checkSignable(kit, leaf, digestHex, kind) {
  if (!isLeaf(leaf)) throw new LeafExhaustedError(`Leaf ${leaf} is out of range.`);
  if (leaf === LAST_LEAF && kind !== ROTATE_KEY) {
    throw new LeafExhaustedError('Leaf 1023 may only be used to rotate the key.');
  }
  if (kit.revealed.includes(leaf)) {
    const stored = kit.revealedDigests[leaf];
    if (!stored || normHex(stored) !== normHex(digestHex)) {
      throw new LeafReuseError(`Leaf ${leaf} already signed a different action. Refusing to sign again.`);
    }
    return;
  }
  if (leaf < floorLeaf(kit)) {
    throw new LeafReuseError(`Leaf ${leaf} is below the kit's next leaf (${floorLeaf(kit)}). Refusing.`);
  }
}

/** New kit with `leaf` revealed for `digestHex` and nextLeaf = leaf + 1. Input is not modified. */
export function markRevealed(kit, leaf, digestHex) {
  if (!isLeaf(leaf)) throw new LeafExhaustedError(`Leaf ${leaf} is out of range.`);
  if (!HEX32.test(digestHex)) throw new TypeError('digest must be 0x + 64 hex');
  const prev = kit.revealedDigests[leaf];
  if (kit.revealed.includes(leaf) && (!prev || normHex(prev) !== normHex(digestHex))) {
    throw new LeafReuseError(`Leaf ${leaf} already signed a different action.`);
  }
  const revealed = kit.revealed.includes(leaf) ? [...kit.revealed] : [...kit.revealed, leaf].sort((a, b) => a - b);
  return {
    ...kit,
    nextLeaf: leaf + 1,
    revealed,
    revealedDigests: { ...kit.revealedDigests, [leaf]: digestHex },
  };
}

/** 1023 - highest used/revealed leaf (counts the rotate-only leaf 1023). */
export function leavesLeft(kit, highestOnchainUsed = -1) {
  const highest = Math.max(kit.nextLeaf - 1, maxRevealed(kit), highestOnchainUsed);
  return Math.max(0, LAST_LEAF - highest);
}

/** Validate an opened kit before it is used for anything. Throws KitInvalidError. */
export function validateKit(kit, chainId) {
  const bad = (m) => { throw new KitInvalidError(`Invalid key kit: ${m}.`); };
  if (kit === null || typeof kit !== 'object' || Array.isArray(kit)) bad('not an object');
  if (kit.v !== 1) bad('unsupported version');
  if (!Number.isSafeInteger(kit.chainId) || kit.chainId <= 0) bad('chainId missing');
  if (kit.chainId !== chainId) bad(`it belongs to chain ${kit.chainId}, but chain ${chainId} is selected`);
  if (typeof kit.seed !== 'string' || !/^(0x)?[0-9a-fA-F]{64}$/.test(kit.seed)) bad('seed must be 32 bytes of hex');
  if (typeof kit.vault !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(kit.vault)) bad('vault must be a 20-byte address');
  if (/^0x0{40}$/.test(kit.vault)) bad('vault is the zero address');
  // nextLeaf may be 1024 once the rotate-only leaf 1023 has been revealed
  if (!Number.isInteger(kit.nextLeaf) || kit.nextLeaf < 0 || kit.nextLeaf > LEAVES) bad('nextLeaf must be 0..1023');
  if (!Array.isArray(kit.revealed) || !kit.revealed.every(isLeaf)) bad('revealed must be leaves 0..1023');
  if (new Set(kit.revealed).size !== kit.revealed.length) bad('revealed has duplicates');
  const rd = kit.revealedDigests;
  if (rd === null || typeof rd !== 'object' || Array.isArray(rd)) bad('revealedDigests must be an object');
  for (const [k, d] of Object.entries(rd)) {
    if (!/^\d+$/.test(k) || !isLeaf(Number(k)) || !kit.revealed.includes(Number(k))) bad(`revealedDigests has a stray leaf ${k}`);
    if (typeof d !== 'string' || !HEX32.test(d)) bad(`revealedDigests[${k}] is not a 32-byte hex digest`);
  }
  if (kit.migratedTo !== undefined && !/^0x[0-9a-fA-F]{40}$/.test(kit.migratedTo)) bad('migratedTo must be an address');
  return kit;
}

/**
 * Sign `digest32` with `leaf` after the leaf checks, then verify the signature against the key
 * the vault holds on-chain (`onchain = {pubSeed, root}` as bytes). Throws instead of returning
 * a signature that would not verify.
 */
export function signAction(kit, key, leaf, digest32, kind, onchain) {
  checkSignable(kit, leaf, bytesToHex(digest32), kind);
  const seed = hexToBytes(kit.seed, 32);
  const sig = sign(seed, key.pubSeed, key.leafPks, leaf, digest32);
  if (!verify(onchain.pubSeed, onchain.root, digest32, sig)) {
    throw new Error('Signature failed self-verification against the on-chain key. Nothing was sent.');
  }
  return sig;
}

/** A new, unused kit for `vault`. `seed` must be fresh from crypto.getRandomValues and never reused. */
export function freshKit(chainId, vault, seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('seed must be 32 bytes');
  return { v: 1, chainId, vault, seed: bytesToHex(seed).slice(2), nextLeaf: 0, revealed: [], revealedDigests: {} };
}

/** 32 fresh random bytes. Every vault and every rotation gets its own. */
export function newSeed() {
  return globalThis.crypto.getRandomValues(new Uint8Array(32));
}
