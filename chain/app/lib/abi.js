// Minimal ABI encoder for the QVault functions only (no external dependencies besides keccak).
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';

const enc = new TextEncoder();
const ACTION_TAG = keccak_256(enc.encode('QVAULT_ACTION_V1'));
const MAX_U256 = (1n << 256n) - 1n;

const selector = (sig) => keccak_256(enc.encode(sig)).slice(0, 4);
const SEL_EXECUTE = selector('execute(uint8,bytes,bytes)');
const SEL_CREATE = selector('create(bytes32,bytes32)');

const toHex = (u) => '0x' + Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');

function fromHex(h, bytes, name) {
  if (typeof h !== 'string' || !/^0x[0-9a-fA-F]*$/.test(h) || h.length !== 2 + bytes * 2) {
    throw new TypeError(`${name} must be a 0x hex string of ${bytes} bytes`);
  }
  const out = new Uint8Array(bytes);
  for (let i = 0; i < bytes; i++) out[i] = parseInt(h.slice(2 + i * 2, 4 + i * 2), 16);
  return out;
}

function word(v, name) {
  if (typeof v !== 'bigint' && !Number.isSafeInteger(v)) throw new TypeError(`${name} must be an integer`);
  return uint(BigInt(v), name);
}

function uint(v, name) {
  if (typeof v !== 'bigint' || v < 0n || v > MAX_U256) throw new TypeError(`${name} must be a bigint in uint256 range`);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0 && v > 0n; i--, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
}

function addr(a, name) {
  const w = new Uint8Array(32);
  w.set(fromHex(a, 20, name), 12);
  return w;
}

function bytes32(b, name) {
  if (b instanceof Uint8Array) {
    if (b.length !== 32) throw new TypeError(`${name} must be 32 bytes`);
    return b;
  }
  return fromHex(b, 32, name);
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function dynBytes(b) {
  const pad = (32 - (b.length % 32)) % 32;
  return concat([uint(BigInt(b.length), 'length'), b, new Uint8Array(pad)]);
}

function isObj(f) { return f !== null && typeof f === 'object'; }

export function encodeParams(kind, f) {
  if (!isObj(f)) throw new TypeError('fields must be an object');
  switch (kind) {
    case 0:
      return concat([addr(f.to, 'to'), uint(f.amount, 'amount')]);
    case 1:
      return concat([addr(f.token, 'token'), addr(f.to, 'to'), uint(f.amount, 'amount')]);
    case 2:
      return concat([bytes32(f.newPubSeed, 'newPubSeed'), bytes32(f.newRoot, 'newRoot')]);
    case 3: {
      if (!Array.isArray(f.tokens)) throw new TypeError('tokens must be an array');
      return concat([
        addr(f.newVault, 'newVault'),
        uint(64n, 'offset'),
        uint(BigInt(f.tokens.length), 'length'),
        ...f.tokens.map((t, i) => addr(t, `tokens[${i}]`)),
      ]);
    }
    default:
      throw new TypeError('unknown action kind');
  }
}

function encodeSig(sig) {
  if (!isObj(sig) || !Number.isInteger(sig.leaf) || sig.leaf < 0 || sig.leaf > 0xffffffff) {
    throw new TypeError('sig.leaf must be a uint32');
  }
  if (!Array.isArray(sig.chains) || sig.chains.length !== 67) throw new TypeError('sig.chains must have 67 entries');
  if (!Array.isArray(sig.path) || sig.path.length !== 10) throw new TypeError('sig.path must have 10 entries');
  return concat([
    word(sig.leaf, 'leaf'),
    ...sig.chains.map((c, i) => bytes32(c, `chains[${i}]`)),
    ...sig.path.map((p, i) => bytes32(p, `path[${i}]`)),
  ]);
}

export function encodeExecute(kind, params, sig) {
  if (!Number.isInteger(kind) || kind < 0 || kind > 255) throw new TypeError('kind must be a uint8');
  if (!(params instanceof Uint8Array)) throw new TypeError('params must be a Uint8Array');
  const p = dynBytes(params);
  const s = dynBytes(encodeSig(sig));
  return toHex(concat([
    SEL_EXECUTE,
    word(kind, 'kind'),
    uint(96n, 'offset'),
    uint(BigInt(96 + p.length), 'offset'),
    p,
    s,
  ]));
}

export function encodeCreate(pubSeed, root) {
  return toHex(concat([SEL_CREATE, bytes32(pubSeed, 'pubSeed'), bytes32(root, 'root')]));
}

export function actionDigest({ chainId, vault, nonce, kind, params }) {
  if (!(params instanceof Uint8Array)) throw new TypeError('params must be a Uint8Array');
  return keccak_256(concat([
    ACTION_TAG,
    uint(BigInt(chainId), 'chainId'),
    addr(vault, 'vault'),
    uint(BigInt(nonce), 'nonce'),
    word(kind, 'kind'),
    keccak_256(params),
  ]));
}
