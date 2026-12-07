// On-chain reads for Vex / VexFactory over JSON-RPC, and the one pipeline that turns an
// action into signed calldata. Used by the app and by e2e/flow.mjs, so both run the same checks.
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { rpc, RpcError } from './rpc.js';
import { encodeParams, encodeExecute, actionDigest } from './abi.js';
import { nextLeaf, findRetryLeaf, signAction, markRevealed, highestUsedLeaf, bytesToHex, hexToBytes } from './signer.js';
import { computeVaultAddress } from './create2.js';
import { parseDecimals } from './units.js';

const enc = new TextEncoder();
const sel = (sig) => bytesToHex(keccak_256(enc.encode(sig)).slice(0, 4));
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const addrWord = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const b32Word = (b) => (b instanceof Uint8Array ? bytesToHex(b) : b).slice(2).toLowerCase();

export class DigestMismatchError extends Error {
  constructor(local, remote) {
    super(`The vault computes a different digest (${remote}) than this app (${local}). Refusing to sign.`);
    this.name = 'DigestMismatchError';
  }
}
export class VaultAddressMismatchError extends Error {
  constructor(local, remote) {
    super(`The network's factory predicts vault ${remote}, but this app computes ${local}. Refusing to use either.`);
    this.name = 'VaultAddressMismatchError';
  }
}
export class KeyMismatchError extends Error {
  constructor(msg) { super(msg); this.name = 'KeyMismatchError'; }
}

// ----------------------------------------------------------------- revert decoding

const ERRORS = {
  [sel('BadKey()')]: () => 'BadKey: the key must be non-zero',
  [sel('InsufficientGas()')]: () => 'InsufficientGas: the transaction gas limit is too low for the action; send it again with more gas (the leaf was not spent)',
  [sel('NotSelf()')]: () => 'NotSelf',
  [sel('InvalidSignature()')]: () => 'InvalidSignature: the vault rejected the signature',
  [sel('LeafUsed(uint256)')]: (d) => `LeafUsed: leaf ${BigInt('0x' + d.slice(0, 64))} was already used`,
  [sel('LastLeafOnlyRotates()')]: () => 'LastLeafOnlyRotates: leaf 1023 can only rotate the key',
  [sel('UnknownKind(uint8)')]: () => 'UnknownKind',
  [sel('TransferFailed()')]: () => 'TransferFailed: the transfer was refused (balance too low, or the recipient/token rejected it)',
  [sel('KeyAlreadyUsed()')]: () => 'KeyAlreadyUsed: this key was installed in the vault before',
  [sel('VaultExists(address)')]: (d) => `VaultExists: a vault already exists at 0x${d.slice(24, 64)}`,
  // VexV2 / VexFactoryV2
  [sel('WrongKey()')]: () => 'WrongKey: the public key is not the vault\'s main key',
  [sel('KeyNotRegistered()')]: () => 'KeyNotRegistered: that ML-DSA key is not registered in the verifier',
  [sel('SameKey()')]: () => 'SameKey: that key is already the main key',
  [sel('BadGuardians()')]: () => 'BadGuardians: guardians must be all zero or three distinct non-zero addresses',
  [sel('BadRecoveryKey()')]: () => 'BadRecoveryKey: the recovery key must be non-zero',
  [sel('RecoveryPending()')]: () => 'RecoveryPending: a recovery proposal is already pending',
  [sel('NoPendingRecovery()')]: () => 'NoPendingRecovery: there is no recovery proposal to finalize',
  [sel('TooEarly()')]: () => 'TooEarly: the 48-hour recovery delay has not passed',
  [sel('NotGuardian()')]: () => 'NotGuardian: the sender is not a guardian of this vault',
  [sel('AlreadyApproved()')]: () => 'AlreadyApproved: this guardian already approved that key',
  // VexV2 daily key, agents, sentinel
  [sel('Frozen()')]: () => 'Frozen: the vault is frozen by its sentinel (spends refused until the main key signs Unfreeze)',
  [sel('NotSentinel()')]: () => 'NotSentinel: the sender is not the vault\'s sentinel',
  [sel('NotDailyKey()')]: () => 'NotDailyKey: the sender is not the vault\'s daily key',
  [sel('NoLimit(address)')]: (d) => `NoLimit: the daily key has no limit for token 0x${d.slice(24, 64)}`,
  [sel('OverLimit(uint256)')]: (d) => `OverLimit: over today's limit, ${BigInt('0x' + d.slice(0, 64))} left (base units)`,
  [sel('BadPolicy()')]: () => 'BadPolicy: the policy or amount is not allowed',
  [sel('BadRecipient()')]: () => 'BadRecipient: the recipient is the zero address or the vault itself',
  [sel('NotAgent()')]: () => 'NotAgent: the address is not an agent of this vault',
  [sel('AgentExpired()')]: () => 'AgentExpired: this agent has expired',
  [sel('RecipientNotAllowed()')]: () => 'RecipientNotAllowed: the recipient is not on the agent\'s list',
  [sel('WrongToken()')]: () => 'WrongToken: the agent may not spend this token',
  [sel('TooManyAgents()')]: () => 'TooManyAgents: the vault already has 8 agents',
};

export function decodeRevert(data) {
  if (typeof data !== 'string' || data.length < 10) return null;
  const f = ERRORS[data.slice(0, 10).toLowerCase()];
  return f ? f(data.slice(10)) : `reverted (${data.slice(0, 10)})`;
}

/** Re-throw an RpcError with the vault's custom error name when it carries revert data. */
function explain(e) {
  if (e instanceof RpcError) {
    const data = typeof e.data === 'string' ? e.data : e.data && e.data.data;
    const why = decodeRevert(data);
    if (why) return new Error(`Transaction would revert: ${why}`);
  }
  return e;
}

// ----------------------------------------------------------------- reads

export async function call(url, to, data, block = 'latest') {
  try {
    return await rpc(url, 'eth_call', [{ to, data }, block]);
  } catch (e) {
    throw explain(e);
  }
}

const toBig = (h) => BigInt(h === '0x' ? 0 : h);

export const getBalance = async (url, a) => toBig(await rpc(url, 'eth_getBalance', [a, 'latest']));
export const getCode = (url, a) => rpc(url, 'eth_getCode', [a, 'latest']);
export const hasCode = async (url, a) => (await getCode(url, a)).length > 2;
export const getChainId = async (url) => Number(await rpc(url, 'eth_chainId', []));

const ACTION_FAILED_TOPIC = bytesToHex(keccak_256(enc.encode('ActionFailed(uint256,uint8,bytes)')));

/**
 * After a mined stage-1 execute: null if the action ran, else a message when the vault spent the leaf and the nonce
 * but the transfer or migration itself failed (ActionFailed: balance too low, a recipient or token refused, ...).
 */
export function actionFailure(receipt, vault) {
  for (const log of receipt.logs || []) {
    if (log.address.toLowerCase() !== vault.toLowerCase() || log.topics[0] !== ACTION_FAILED_TOPIC) continue;
    const d = log.data.replace(/^0x/, '');
    const len = Number(BigInt('0x' + d.slice(128, 192)));
    const reason = d.slice(192, 192 + 2 * len);
    return reason.length >= 8 ? decodeRevert('0x' + reason) : 'the action ran out of its gas budget or failed without a reason';
  }
  return null;
}

/**
 * Vault state at one block: nonce, epoch, key, and `highestUsed`, the highest leaf used in the
 * current key epoch (-1 if none), read from the 4 public usedBitmap words epoch*4 .. epoch*4+3.
 * A pinned block number keeps all reads consistent; 'latest' is resolved to a number first.
 */
export async function readVault(url, vault, block = 'latest') {
  const at = block === 'latest' ? await rpc(url, 'eth_blockNumber', []) : block;
  const [nonce, epochH, pubSeed, root] = await Promise.all([
    call(url, vault, sel('nonce()'), at),
    call(url, vault, sel('epoch()'), at),
    call(url, vault, sel('pubSeed()'), at),
    call(url, vault, sel('root()'), at),
  ]);
  const epoch = toBig(epochH);
  const words = await Promise.all([0n, 1n, 2n, 3n].map(async (k) => toBig(
    await call(url, vault, sel('usedBitmap(uint256)') + word(epoch * 4n + k), at))));
  return {
    nonce: toBig(nonce), epoch, pubSeed: hexToBytes(pubSeed, 32), root: hexToBytes(root, 32),
    highestUsed: highestUsedLeaf(words),
  };
}

export async function isLeafUsed(url, vault, leaf) {
  return toBig(await call(url, vault, sel('isLeafUsed(uint256)') + word(leaf))) !== 0n;
}

export async function onchainDigest(url, vault, kind, params, block = 'latest') {
  const pad = (32 - (params.length % 32)) % 32;
  const data = sel('digest(uint8,bytes)') + word(kind) + word(64) + word(params.length)
    + bytesToHex(params).slice(2) + '00'.repeat(pad);
  return (await call(url, vault, data, block)).toLowerCase();
}

/** keccak256(abi.encode(pubSeed, root)), the vault's usedKey id (the factory salt also binds the chain id). */
export const keyId = (pubSeed, root) => bytesToHex(keccak_256(hexToBytes('0x' + b32Word(pubSeed) + b32Word(root), 64)));

export async function isKeyUsed(url, vault, pubSeed, root) {
  return toBig(await call(url, vault, sel('usedKey(bytes32)') + keyId(pubSeed, root).slice(2))) !== 0n;
}

/**
 * Vault address for (pubSeed, root) on network `net` = {chainId, factory, verifier} (from config.js).
 * Computed locally (CREATE2, lib/create2.js); the RPC's factory.predict must agree or this throws.
 */
export async function predictVault(url, net, pubSeed, root) {
  const local = computeVaultAddress({ chainId: net.chainId, factory: net.factory, verifier: net.verifier, pubSeed, root });
  const r = await call(url, net.factory, sel('predict(bytes32,bytes32)') + b32Word(pubSeed) + b32Word(root));
  const remote = ('0x' + r.slice(-40)).toLowerCase();
  if (remote !== local) throw new VaultAddressMismatchError(local, remote);
  return local;
}

function decodeString(h) {
  const s = h.slice(2);
  if (s.length === 64) { // bytes32-style symbol
    return new TextDecoder().decode(hexToBytes('0x' + s).filter((b) => b !== 0));
  }
  const len = Number(BigInt('0x' + s.slice(64, 128)));
  return new TextDecoder().decode(hexToBytes('0x' + s.slice(128, 128 + len * 2)));
}

/**
 * { decimals, symbol, balance } of an ERC-20 for `holder`. decimals is null when decimals() reverts or does not answer
 * exactly one 32-byte word with a value 0..77 (an empty '0x' answer is NOT 0 decimals): callers must then refuse to
 * parse amounts and show base units.
 */
export async function tokenInfo(url, token, holder) {
  if (!(await hasCode(url, token))) throw new Error('That token address has no contract on this chain.');
  const [decimals, sym, bal] = await Promise.all([
    call(url, token, sel('decimals()')).then(parseDecimals, () => null),
    call(url, token, sel('symbol()')).catch(() => '0x'),
    call(url, token, sel('balanceOf(address)') + addrWord(holder)),
  ]);
  let symbol = '?';
  try { symbol = decodeString(sym).replace(/[^\x20-\x7e]/g, '').slice(0, 12) || '?'; } catch { /* keep '?' */ }
  return { decimals, symbol, balance: toBig(bal) };
}

// ----------------------------------------------------------------- the signing pipeline

/**
 * Build signed `execute` calldata for one action. Steps, any failure throws and nothing is signed:
 *  1. read nonce / pubSeed / root at one block; the kit's key must be the vault's current key;
 *  2. digest computed locally (actionDigest) must equal the vault's own digest(kind, params);
 *  3. leaf = a revealed leaf that already signed this exact digest and is above the highest used
 *     on-chain leaf (re-send), else nextLeaf(): above both the kit's record and the highest used leaf;
 *  4. sign, and verify the signature against the on-chain key.
 * Returns the updated kit (`kitAfter`, leaf marked revealed): the caller must seal and save it
 * BEFORE the calldata leaves the browser.
 */
export async function prepareAction({ url, chainId, kit, key, kind, fields }) {
  const params = encodeParams(kind, fields);
  const block = await rpc(url, 'eth_blockNumber', []);
  const st = await readVault(url, kit.vault, block);
  if (bytesToHex(st.pubSeed) !== bytesToHex(key.pubSeed) || bytesToHex(st.root) !== bytesToHex(key.root)) {
    throw new KeyMismatchError('This kit is not the vault\'s current key (it was rotated). Open the newest kit.');
  }
  const local = actionDigest({ chainId, vault: kit.vault, nonce: st.nonce, kind, params });
  const digestHex = bytesToHex(local);
  const remote = await onchainDigest(url, kit.vault, kind, params, block);
  if (remote !== digestHex) throw new DigestMismatchError(digestHex, remote);

  const used = (l) => isLeafUsed(url, kit.vault, l);
  const retry = await findRetryLeaf(kit, digestHex, used, st.highestUsed);
  const leaf = retry ?? await nextLeaf(kit, used, { kind, highestOnchainUsed: st.highestUsed });
  const sig = signAction(kit, key, leaf, local, kind, st);
  return {
    leaf, retry: retry !== null, nonce: st.nonce, digestHex, params,
    calldata: encodeExecute(kind, params, sig),
    kitAfter: markRevealed(kit, leaf, digestHex),
  };
}

/** eth_call the transaction first so a revert is reported by name instead of burning gas. */
export async function simulate(url, tx) {
  try {
    await rpc(url, 'eth_call', [tx, 'latest']);
  } catch (e) {
    throw explain(e);
  }
}

export async function waitReceipt(url, hash, { timeoutMs = 180000, intervalMs = 1500 } = {}) {
  const t0 = Date.now();
  for (;;) {
    const r = await rpc(url, 'eth_getTransactionReceipt', [hash]);
    if (r) {
      if (r.status !== '0x1') throw new Error(`Transaction ${hash} reverted on-chain.`);
      return r;
    }
    if (Date.now() - t0 > timeoutMs) throw new Error(`No receipt for ${hash} yet. Check the explorer before retrying.`);
    await new Promise((res) => setTimeout(res, intervalMs));
  }
}

/**
 * Kit file name: chain, vault prefix, KEY id (first 8 hex of keyId(pubSeed, root)) and next leaf,
 * so kits of a rotated (retired) key never share a name with kits of the current key.
 */
export function kitFilename(kit, key, tag = '') {
  const kid = keyId(key.pubSeed, key.root).slice(2, 10);
  return `vex-kit-${kit.chainId}-${kit.vault.slice(2, 10).toLowerCase()}-key${kid}-leaf${kit.nextLeaf}${tag}.txt`;
}
