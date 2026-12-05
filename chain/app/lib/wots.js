// WOTS+ (w=16) over a height-10 Merkle tree, all hashing keccak256.
// Byte layout is fixed by the Keycove chain parameters; the Solidity verifier mirrors it.
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';

export const LEN = 67;
export const H = 10;
export const LEAVES = 1024;
const LEN1 = 64;
const MAX = 15;

const enc = new TextEncoder();

function u32(buf, off, v) {
  buf[off] = (v >>> 24) & 0xff;
  buf[off + 1] = (v >>> 16) & 0xff;
  buf[off + 2] = (v >>> 8) & 0xff;
  buf[off + 3] = v & 0xff;
}

function checkLen(name, a) {
  if (!(a instanceof Uint8Array) || a.length !== 32) throw new Error(`${name} must be 32 bytes`);
}

export function digits(digest32) {
  checkLen('digest', digest32);
  const d = new Array(LEN);
  let sum = 0;
  for (let i = 0; i < 32; i++) {
    d[2 * i] = digest32[i] >> 4;
    d[2 * i + 1] = digest32[i] & 15;
  }
  for (let i = 0; i < LEN1; i++) sum += MAX - d[i];
  d[64] = (sum >> 8) & 15;
  d[65] = (sum >> 4) & 15;
  d[66] = sum & 15;
  return d;
}

// Applies chain steps from..to-1 starting from x (32 bytes); returns a fresh Uint8Array.
// buf layout: pubSeed(32) | L(4) | i(4) | j(4) | x(32)
function makeStepper(pubSeed) {
  const buf = new Uint8Array(76);
  buf.set(pubSeed, 0);
  return function chain(leaf, i, x, from, to) {
    u32(buf, 32, leaf);
    u32(buf, 36, i);
    buf.set(x, 44);
    for (let j = from; j < to; j++) {
      u32(buf, 40, j);
      buf.set(keccak_256(buf), 44);
    }
    return buf.slice(44, 76);
  };
}

function secretKey(seed, leaf, i) {
  const b = new Uint8Array(40);
  b.set(seed, 0);
  u32(b, 32, leaf);
  u32(b, 36, i);
  return keccak_256(b);
}

function leafHash(pubSeed, leaf, ends) {
  const b = new Uint8Array(36 + 32 * LEN);
  b.set(pubSeed, 0);
  u32(b, 32, leaf);
  for (let i = 0; i < LEN; i++) b.set(ends[i], 36 + 32 * i);
  return keccak_256(b);
}

function node(pubSeed, level, index, left, right) {
  const b = new Uint8Array(32 + 1 + 4 + 64);
  b.set(pubSeed, 0);
  b[32] = level;
  u32(b, 33, index);
  b.set(left, 37);
  b.set(right, 69);
  return keccak_256(b);
}

function derivePubSeed(seed) {
  const tag = enc.encode('KEYCOVE-PUBSEED');
  const b = new Uint8Array(tag.length + 32);
  b.set(tag, 0);
  b.set(seed, tag.length);
  return keccak_256(b);
}

export function deriveKey(seed32, onProgress) {
  checkLen('seed', seed32);
  const pubSeed = derivePubSeed(seed32);
  const chain = makeStepper(pubSeed);
  const leafPks = new Array(LEAVES);
  for (let l = 0; l < LEAVES; l++) {
    const ends = new Array(LEN);
    for (let i = 0; i < LEN; i++) ends[i] = chain(l, i, secretKey(seed32, l, i), 0, MAX);
    leafPks[l] = leafHash(pubSeed, l, ends);
    if (onProgress) onProgress(l + 1, LEAVES);
  }
  let level = leafPks;
  for (let lv = 1; lv <= H; lv++) {
    const next = new Array(level.length / 2);
    for (let k = 0; k < next.length; k++) next[k] = node(pubSeed, lv, k, level[2 * k], level[2 * k + 1]);
    level = next;
  }
  return { pubSeed, root: level[0], leafPks };
}

export function sign(seed32, pubSeed, leafPks, leaf, digest32) {
  checkLen('seed', seed32);
  checkLen('pubSeed', pubSeed);
  if (!Number.isInteger(leaf) || leaf < 0 || leaf >= LEAVES) throw new Error('leaf out of range');
  const d = digits(digest32);
  const chain = makeStepper(pubSeed);
  const chains = new Array(LEN);
  for (let i = 0; i < LEN; i++) chains[i] = chain(leaf, i, secretKey(seed32, leaf, i), 0, d[i]);

  const path = new Array(H);
  let level = leafPks;
  let idx = leaf;
  for (let lv = 0; lv < H; lv++) {
    path[lv] = level[idx ^ 1];
    const next = new Array(level.length / 2);
    for (let k = 0; k < next.length; k++) next[k] = node(pubSeed, lv + 1, k, level[2 * k], level[2 * k + 1]);
    level = next;
    idx >>= 1;
  }
  return { leaf, chains, path };
}

export function verify(pubSeed, root, digest32, sig) {
  try {
    checkLen('pubSeed', pubSeed);
    checkLen('root', root);
    if (!sig || !Number.isInteger(sig.leaf) || sig.leaf < 0 || sig.leaf >= LEAVES) return false;
    if (sig.chains.length !== LEN || sig.path.length !== H) return false;
    const d = digits(digest32);
    const chain = makeStepper(pubSeed);
    const ends = new Array(LEN);
    for (let i = 0; i < LEN; i++) {
      checkLen('chain', sig.chains[i]);
      ends[i] = chain(sig.leaf, i, sig.chains[i], d[i], MAX);
    }
    let cur = leafHash(pubSeed, sig.leaf, ends);
    let idx = sig.leaf;
    for (let lv = 0; lv < H; lv++) {
      checkLen('path', sig.path[lv]);
      const parent = idx >> 1;
      cur = idx & 1 ? node(pubSeed, lv + 1, parent, sig.path[lv], cur) : node(pubSeed, lv + 1, parent, cur, sig.path[lv]);
      idx = parent;
    }
    return cur.length === 32 && cur.every((b, i) => b === root[i]);
  } catch {
    return false;
  }
}
