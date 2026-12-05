// Minimal ABI encoder for the Vex and VexV2 functions only (no external dependencies besides keccak).
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';

const enc = new TextEncoder();
const ACTION_TAG = keccak_256(enc.encode('VEX_ACTION_V1'));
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

// ----------------------------------------------------------------- VexV2 (stage 2)
// Main key: ML-DSA-65, digest = keccak256(abi.encode(keccak256("VEX_V2_ACTION"), chainid, vault, nonce, uint8 kind,
// keccak256(params))). Recovery key: WOTS+ Merkle (stage-1 signature encoding), digest = keccak256(abi.encode(
// keccak256("VEX_V2_RECOVERY"), chainid, vault, recoveryNonce, newMainKeyHash)). Checked byte for byte against
// chain/test/vectors/digest-v2.json (forge test_exportDigestVectorV2) by test/abi-v2.test.mjs.

const ACTION_TAG_V2 = keccak_256(enc.encode('VEX_V2_ACTION'));
const RECOVERY_TAG = keccak_256(enc.encode('VEX_V2_RECOVERY'));
const SEL_EXECUTE_V2 = selector('execute(uint8,bytes,bytes,bytes)');
const SEL_PROPOSE = selector('proposeRecovery(bytes32,bytes)');
const SEL_APPROVE = selector('approveRecovery(bytes32)');
const SEL_FINALIZE = selector('finalizeRecovery()');
const SEL_REGISTER = selector('register(bytes)');
const SEL_DAILY_SPEND = selector('dailySpend(address,address,uint256)');
const SEL_AGENT_SPEND = selector('agentSpend(address,address,uint256)');
const SEL_FREEZE = selector('freeze()');
const SEL_CREATE_V2 = selector('create(bytes32,bytes32,bytes32,address[3])');

export const ML_DSA_PK_BYTES = 1952;
export const ML_DSA_SIG_BYTES = 3309;

export const KIND_V2 = Object.freeze({
  TransferETH: 0, TransferERC20: 1, RotateMain: 2, Migrate: 3, SetRecovery: 4, SetGuardians: 5, CancelRecovery: 6,
  SetDailyKey: 7, SetAgent: 8, RevokeAgent: 9, SetSentinel: 10, Unfreeze: 11,
});

const MAX_POLICY_ITEMS = 8;
const MAX_U64 = (1n << 64n) - 1n;

function addrList(list, name) {
  if (!Array.isArray(list) || list.length > MAX_POLICY_ITEMS) throw new TypeError(`${name} must be an array of at most ${MAX_POLICY_ITEMS}`);
  return list.map((a, i) => addr(a, `${name}[${i}]`));
}

// abi.encode(address, address[], uint256[]) for SetDailyKey: head = (key, offset of tokens, offset of limits), then tails.
function encodeSetDailyKey({ key, tokens, limits }) {
  const t = addrList(tokens, 'tokens');
  if (!Array.isArray(limits) || limits.length !== t.length) throw new TypeError('limits must match tokens in length');
  return concat([
    addr(key, 'key'), uint(96n, 'offset'), uint(BigInt(96 + 32 * (1 + t.length)), 'offset'),
    uint(BigInt(t.length), 'length'), ...t,
    uint(BigInt(limits.length), 'length'), ...limits.map((l, i) => uint(l, `limits[${i}]`)),
  ]);
}

// abi.encode(address agent, address token, address[] recipients, uint256 dailyLimit, uint64 expiry).
function encodeSetAgent({ agent, token, recipients, dailyLimit, expiry }) {
  const r = addrList(recipients, 'recipients');
  if (typeof expiry !== 'bigint' || expiry > MAX_U64) throw new TypeError('expiry must be a bigint that fits uint64');
  return concat([
    addr(agent, 'agent'), addr(token, 'token'), uint(160n, 'offset'), uint(dailyLimit, 'dailyLimit'), uint(expiry, 'expiry'),
    uint(BigInt(r.length), 'length'), ...r,
  ]);
}

function guardianWords(g) {
  if (!Array.isArray(g) || g.length !== 3) throw new TypeError('guardians must be an array of 3 addresses');
  return g.map((a, i) => addr(a, `guardians[${i}]`));
}

function sized(b, n, name) {
  if (!(b instanceof Uint8Array) || b.length !== n) throw new TypeError(`${name} must be ${n} bytes`);
  return b;
}

/** abi.encode of the V2 action's fields (kinds 6 CancelRecovery and 11 Unfreeze have none: empty params). */
export function encodeParamsV2(kind, f) {
  if (!isObj(f)) throw new TypeError('fields must be an object');
  switch (kind) {
    case 0: case 1: case 3:
      return encodeParams(kind, f); // same layouts as stage 1
    case 2:
      return bytes32(f.newMainKeyHash, 'newMainKeyHash').slice();
    case 4:
      return concat([bytes32(f.pubSeed, 'pubSeed'), bytes32(f.root, 'root')]);
    case 5:
      return concat(guardianWords(f.guardians));
    case 6:
      if (Object.keys(f).length) throw new TypeError('CancelRecovery takes no fields');
      return new Uint8Array(0);
    case 7:
      return encodeSetDailyKey(f);
    case 8:
      return encodeSetAgent(f);
    case 9:
      return addr(f.agent, 'agent');
    case 10:
      return addr(f.sentinel, 'sentinel');
    case 11:
      if (Object.keys(f).length) throw new TypeError('Unfreeze takes no fields');
      return new Uint8Array(0);
    default:
      throw new TypeError('unknown V2 action kind');
  }
}

/** execute(uint8 kind, bytes params, bytes pk, bytes sig) calldata. */
export function encodeExecuteV2(kind, params, pk, sig) {
  if (!Number.isInteger(kind) || kind < 0 || kind > 255) throw new TypeError('kind must be a uint8');
  if (!(params instanceof Uint8Array)) throw new TypeError('params must be a Uint8Array');
  const p = dynBytes(params);
  const k = dynBytes(sized(pk, ML_DSA_PK_BYTES, 'pk'));
  const s = dynBytes(sized(sig, ML_DSA_SIG_BYTES, 'sig'));
  return toHex(concat([
    SEL_EXECUTE_V2,
    word(kind, 'kind'),
    uint(128n, 'offset'),
    uint(BigInt(128 + p.length), 'offset'),
    uint(BigInt(128 + p.length + k.length), 'offset'),
    p, k, s,
  ]));
}

export function actionDigestV2({ chainId, vault, nonce, kind, params }) {
  if (!(params instanceof Uint8Array)) throw new TypeError('params must be a Uint8Array');
  return keccak_256(concat([
    ACTION_TAG_V2,
    uint(BigInt(chainId), 'chainId'),
    addr(vault, 'vault'),
    uint(BigInt(nonce), 'nonce'),
    word(kind, 'kind'),
    keccak_256(params),
  ]));
}

export function recoveryDigest({ chainId, vault, recoveryNonce, newMainKeyHash }) {
  return keccak_256(concat([
    RECOVERY_TAG,
    uint(BigInt(chainId), 'chainId'),
    addr(vault, 'vault'),
    uint(BigInt(recoveryNonce), 'recoveryNonce'),
    bytes32(newMainKeyHash, 'newMainKeyHash'),
  ]));
}

/** proposeRecovery(bytes32 newMainKeyHash, bytes wotsSig); `sig` = {leaf, chains[67], path[10]} as from wots.sign. */
export function encodeProposeRecovery(newMainKeyHash, sig) {
  return toHex(concat([SEL_PROPOSE, bytes32(newMainKeyHash, 'newMainKeyHash'), uint(64n, 'offset'), dynBytes(encodeSig(sig))]));
}

export function encodeApproveRecovery(newMainKeyHash) {
  return toHex(concat([SEL_APPROVE, bytes32(newMainKeyHash, 'newMainKeyHash')]));
}

export function encodeFinalizeRecovery() {
  return toHex(SEL_FINALIZE);
}

/** MlDsa65Verifier.register(bytes pk). */
export function encodeRegister(pk) {
  return toHex(concat([SEL_REGISTER, uint(32n, 'offset'), dynBytes(sized(pk, ML_DSA_PK_BYTES, 'pk'))]));
}

/** dailySpend(address token, address to, uint256 amount); token = address(0) is ETH. Sent by the daily key. */
export function encodeDailySpend({ token, to, amount }) {
  return toHex(concat([SEL_DAILY_SPEND, addr(token, 'token'), addr(to, 'to'), uint(amount, 'amount')]));
}

/** agentSpend(address token, address to, uint256 amount). Sent by an agent. */
export function encodeAgentSpend({ token, to, amount }) {
  return toHex(concat([SEL_AGENT_SPEND, addr(token, 'token'), addr(to, 'to'), uint(amount, 'amount')]));
}

/** freeze(). Sent by the sentinel. */
export function encodeFreeze() {
  return toHex(SEL_FREEZE);
}

/** VexFactoryV2.create(bytes32 mainKeyHash, bytes32 recPubSeed, bytes32 recRoot, address[3] guardians). */
export function encodeCreateV2({ mainKeyHash, recPubSeed, recRoot, guardians }) {
  return toHex(concat([
    SEL_CREATE_V2,
    bytes32(mainKeyHash, 'mainKeyHash'),
    bytes32(recPubSeed, 'recPubSeed'),
    bytes32(recRoot, 'recRoot'),
    ...guardianWords(guardians),
  ]));
}
