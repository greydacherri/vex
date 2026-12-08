// One-time-leaf bookkeeping for a key kit. Pure functions: no network, no DOM.
//
// Rule: a leaf is burned as soon as its signature leaves the browser, whether or not the
// transaction lands. The kit therefore records every revealed leaf and the digest it signed;
// a revealed leaf may only ever sign that same digest again (a re-send), never another one.
//
// Spec section 5: next leaf = max(highest leaf used on-chain, highest leaf in the local record) + 1.
// Leaves below the highest used on-chain leaf are never filled, even if the vault shows them unused:
// an older kit file does not know which of them a newer kit already revealed in a transaction that
// never landed, and signing such a leaf again would give two signatures on one WOTS key.
import { sign, verify, LEAVES } from './wots.js';

export const LAST_LEAF = LEAVES - 1; // 1023: reserved for RotateKey (stage 1)
export const ROTATE_KEY = 2;
export const SCHEME = 'wots-merkle-h10'; // WOTS+ (w=16) under a height-10 Merkle tree
export const SCHEME_MLDSA = 'mldsa65'; // ML-DSA-65 (FIPS 204), the V2 main key
/**
 * Pseudo-kind for a V2 recovery-key proposal (proposeRecovery). VexV2 reserves no leaf of the recovery key, so
 * leaf 1023 may propose like any other; every other stage-1 leaf rule applies unchanged.
 */
export const RECOVERY_PROPOSE = 'recovery-propose';
const lastLeafAllowed = (kind) => kind === ROTATE_KEY || kind === RECOVERY_PROPOSE;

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

const checkHighest = (h) => {
  if (!Number.isInteger(h) || h < -1 || h > LAST_LEAF) {
    throw new TypeError('highestOnchainUsed must be the highest used on-chain leaf (-1 if none)');
  }
  return h;
};

/**
 * Lowest leaf any new signature may use: above the kit's own record (nextLeaf, revealed leaves)
 * and above the highest leaf the vault has used in the current key epoch.
 */
function floorLeaf(kit, highestOnchainUsed) {
  return Math.max(kit.nextLeaf, maxRevealed(kit) + 1, highestOnchainUsed + 1);
}

/**
 * Highest set bit over the 4 usedBitmap words of the current epoch (word k covers leaves
 * 256k..256k+255), or -1 if no leaf is used. `words` are BigInts.
 */
export function highestUsedLeaf(words) {
  if (!Array.isArray(words) || words.length !== 4 || !words.every((w) => typeof w === 'bigint' && w >= 0n)) {
    throw new TypeError('need the 4 usedBitmap words of the epoch');
  }
  for (let k = 3; k >= 0; k--) {
    if (words[k] !== 0n) return k * 256 + words[k].toString(2).length - 1;
  }
  return -1;
}

/**
 * Smallest leaf >= max(kit.nextLeaf, max(kit.revealed)+1, opts.highestOnchainUsed+1) that the
 * vault has not used. `opts.highestOnchainUsed` is required (readVault returns it as highestUsed).
 * Leaf 1023 is only returned when `opts.kind` is RotateKey (2).
 */
export async function nextLeaf(kit, onchainUsed, opts = {}) {
  const highest = checkHighest(opts.highestOnchainUsed);
  const rotating = lastLeafAllowed(opts.kind);
  const limit = rotating ? LAST_LEAF : LAST_LEAF - 1;
  for (let l = floorLeaf(kit, highest); l <= limit; l++) {
    if (!(await onchainUsed(l))) return l;
  }
  throw new LeafExhaustedError(rotating
    ? 'No unused leaf is left in this key.'
    : 'Only the last leaf is left and it can only rotate the key. Rotate now.');
}

/**
 * A leaf this kit revealed, whose stored digest equals `digestHex`, that the vault has not used and
 * that is above the highest used on-chain leaf. Anything else is never re-sent.
 */
export async function findRetryLeaf(kit, digestHex, onchainUsed, highestOnchainUsed) {
  const highest = checkHighest(highestOnchainUsed);
  const want = normHex(digestHex);
  for (const l of [...kit.revealed].sort((a, b) => a - b)) {
    if (l <= highest) continue;
    const d = kit.revealedDigests[l];
    if (d && normHex(d) === want && !(await onchainUsed(l))) return l;
  }
  return null;
}

/**
 * Throws unless `leaf` may sign `digestHex` for action `kind`. `highestOnchainUsed` (default -1)
 * is the highest leaf the vault has used: nothing at or below it is ever signed.
 */
export function checkSignable(kit, leaf, digestHex, kind, highestOnchainUsed = -1) {
  const highest = checkHighest(highestOnchainUsed);
  if (!isLeaf(leaf)) throw new LeafExhaustedError(`Leaf ${leaf} is out of range.`);
  if (leaf === LAST_LEAF && !lastLeafAllowed(kind)) {
    throw new LeafExhaustedError('Leaf 1023 may only be used to rotate the key.');
  }
  if (leaf <= highest) {
    throw new LeafReuseError(`Leaf ${leaf} is at or below the highest leaf the vault has used (${highest}). Refusing.`);
  }
  // The last leaf is never signed while another signature of this kit is still out there unlanded: if that one
  // lands first it takes the nonce, the last-leaf signature can never verify, and with every other leaf used the
  // key is dead (the vault locked for good). Land or re-send the earlier action first.
  if (leaf === LAST_LEAF) {
    const want = normHex(digestHex);
    const open = kit.revealed.filter((l) => l > highest && l !== LAST_LEAF && normHex(kit.revealedDigests[l] ?? '') !== want);
    if (open.length) {
      throw new LeafExhaustedError(`Leaf ${Math.max(...open)} signed an action that has not landed yet. If it lands after this, `
        + 'the last leaf would be wasted and the key could not sign again. Wait for that transaction to confirm, or send '
        + 'the same action again so it lands, then use the last leaf.');
    }
  }
  if (kit.revealed.includes(leaf)) {
    const stored = kit.revealedDigests[leaf];
    if (!stored || normHex(stored) !== normHex(digestHex)) {
      throw new LeafReuseError(`Leaf ${leaf} already signed a different action. Refusing to sign again.`);
    }
    return;
  }
  if (leaf < floorLeaf(kit, highest)) {
    throw new LeafReuseError(`Leaf ${leaf} is below the kit's next leaf (${floorLeaf(kit, highest)}). Refusing.`);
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

const ROLE_LABEL = {
  v1: 'a stage-1 (V1 vault) key kit',
  main: 'a V2 main-key kit (ML-DSA-65)',
  recovery: 'a V2 recovery-key kit (WOTS+)',
};

/** What an opened kit is: 'v1', 'main', 'recovery', or null (unknown). */
export function kitRole(kit) {
  if (kit === null || typeof kit !== 'object' || Array.isArray(kit)) return null;
  if (kit.v === 1 && kit.role === undefined) return 'v1';
  if (kit.v === 2 && (kit.role === 'main' || kit.role === 'recovery')) return kit.role;
  return null;
}

/**
 * Validate an opened kit before it is used for anything. Throws KitInvalidError.
 * `opts = { chainId, version, role }`: version 1 (stage-1 vault, no role) or version 2 with role 'main' or
 * 'recovery'. A bare number is the stage-1 form `validateKit(kit, chainId)`. A kit is accepted only by the screen of
 * its own kind: stage-1 kits (no role; scheme wots-merkle-h10 or missing) only for version 1, main kits only for
 * version 2 role main, recovery kits only for version 2 role recovery. The message names what was expected and what
 * was found.
 */
export function validateKit(kit, opts) {
  const o = typeof opts === 'number' ? { chainId: opts, version: 1 } : (opts || {});
  const { chainId } = o;
  const version = o.version ?? 1;
  if (version !== 1 && version !== 2) throw new TypeError('validateKit: version must be 1 or 2');
  if (version === 1 && o.role !== undefined) throw new TypeError('validateKit: version 1 kits have no role');
  if (version === 2 && o.role !== 'main' && o.role !== 'recovery') throw new TypeError('validateKit: version 2 needs role main or recovery');
  const want = version === 1 ? 'v1' : o.role;

  const bad = (m) => { throw new KitInvalidError(`Invalid key kit: ${m}.`); };
  if (kit === null || typeof kit !== 'object' || Array.isArray(kit)) bad('not an object');
  const found = kitRole(kit);
  if (found === null) {
    bad(`this screen needs ${ROLE_LABEL[want]}, but this file is an unknown kit (v ${JSON.stringify(kit.v)}, role ${JSON.stringify(kit.role)})`);
  }
  if (found !== want) bad(`this screen needs ${ROLE_LABEL[want]}, but this file is ${ROLE_LABEL[found]}`);
  if (found === 'v1') {
    // Kits written before the scheme field existed are wots-merkle-h10, the only stage-1 scheme there is.
    if (kit.scheme !== undefined && kit.scheme !== SCHEME) bad(`unknown key scheme ${JSON.stringify(kit.scheme)}`);
  } else {
    const scheme = found === 'main' ? SCHEME_MLDSA : SCHEME;
    if (kit.scheme !== scheme) bad(`${ROLE_LABEL[found]} must use scheme ${scheme}, found ${JSON.stringify(kit.scheme)}`);
  }
  if (!Number.isSafeInteger(kit.chainId) || kit.chainId <= 0) bad('chainId missing');
  if (kit.chainId !== chainId) bad(`it belongs to chain ${kit.chainId}, but chain ${chainId} is selected`);
  if (typeof kit.seed !== 'string' || !/^(0x)?[0-9a-fA-F]{64}$/.test(kit.seed)) bad('seed must be 32 bytes of hex');
  if (typeof kit.vault !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(kit.vault)) bad('vault must be a 20-byte address');
  if (/^0x0{40}$/.test(kit.vault)) bad('vault is the zero address');
  if (found === 'main') {
    // ML-DSA is stateless: a main kit carries no leaf record. One that does was edited or mixed up with a WOTS kit.
    if (['nextLeaf', 'revealed', 'revealedDigests'].some((f) => kit[f] !== undefined)) bad('a main-key kit has no leaves');
    if (kit.migratedTo !== undefined && !/^0x[0-9a-fA-F]{40}$/.test(kit.migratedTo)) bad('migratedTo must be an address');
    return kit;
  }
  // nextLeaf may be 1024 once leaf 1023 has been revealed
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
 * the vault holds on-chain (`onchain = {pubSeed, root, highestUsed?}`, pubSeed/root as bytes;
 * highestUsed as from readVault, -1 if absent). Throws instead of returning a signature that would
 * not verify.
 */
export function signAction(kit, key, leaf, digest32, kind, onchain) {
  checkSignable(kit, leaf, bytesToHex(digest32), kind, onchain.highestUsed ?? -1);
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
  return { v: 1, scheme: SCHEME, chainId, vault, seed: bytesToHex(seed).slice(2), nextLeaf: 0, revealed: [], revealedDigests: {} };
}

/** A new V2 main-key kit (ML-DSA-65 seed xi). `seed` must be fresh from crypto.getRandomValues and never reused. */
export function freshMainKit(chainId, vault, seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('seed must be 32 bytes');
  return { v: 2, scheme: SCHEME_MLDSA, role: 'main', chainId, vault, seed: bytesToHex(seed).slice(2) };
}

/** A new, unused V2 recovery-key kit (WOTS+ Merkle). Same freshness rule as freshKit. */
export function freshRecoveryKit(chainId, vault, seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('seed must be 32 bytes');
  return {
    v: 2, scheme: SCHEME, role: 'recovery', chainId, vault, seed: bytesToHex(seed).slice(2),
    nextLeaf: 0, revealed: [], revealedDigests: {},
  };
}

/** 32 fresh random bytes. Every vault and every rotation gets its own. */
export function newSeed() {
  return globalThis.crypto.getRandomValues(new Uint8Array(32));
}
