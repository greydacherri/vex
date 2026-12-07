// On-chain reads for VexV2 / VexFactoryV2 / MlDsa65Verifier over JSON-RPC, and the pipelines that turn a
// main-key action or a recovery-key proposal into signed calldata. Used by the app and by e2e/flow-v2.mjs, so both
// run the same checks. (Kept apart from vault.js, the stage-1 module, so neither grows past a readable size.)
//
// Rules enforced here, before anything is signed:
//  - the kit is the right kind for the job (validateKit with version 2 and the role);
//  - the key is the vault's current key (main: keccak256(pk) == mainKeyHash; recovery: (recPubSeed, recRoot));
//  - the locally computed digest equals the vault's own digest()/recoveryDigest() at the same block (eth_call);
//  - the signature verifies (ML-DSA verify / WOTS verify) against the on-chain key before it is returned;
//  - recovery leaves follow the stage-1 rules over the recovery bitmap of the current recovery epoch; the caller must
//    seal and save `kitAfter` BEFORE the calldata leaves the page (the leaf is burned from then on, even if the
//    proposal reverts);
//  - Migrate is refused while a recovery proposal is pending (the contract allows it; the app does not);
//  - transfers and Migrate are refused while the vault is frozen, and the role setters (kinds 7-11) are checked
//    against the roles at the same block (roles-v2.js checkMainKeyPolicy) before anything is signed.
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { rpc } from './rpc.js';
import { encodeParamsV2, encodeExecuteV2, actionDigestV2, recoveryDigest, encodeProposeRecovery, encodeRegister, KIND_V2 } from './abi.js';
import {
  validateKit, nextLeaf, findRetryLeaf, signAction, markRevealed, highestUsedLeaf, bytesToHex, hexToBytes, RECOVERY_PROPOSE,
} from './signer.js';
import { keygen, signAction as mlSign, verifyAction as mlVerify, keyHash } from './mldsa.js';
import { computeVaultAddressV2 } from './create2.js';
import { call, DigestMismatchError, KeyMismatchError, VaultAddressMismatchError } from './vault.js';
import { readRolesV2, readFrozen, checkMainKeyPolicy } from './roles-v2.js';

const enc = new TextEncoder();
const sel = (sig) => bytesToHex(keccak_256(enc.encode(sig)).slice(0, 4));
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const b32Hex = (b) => (b instanceof Uint8Array ? bytesToHex(b) : String(b)).toLowerCase();
const toBig = (h) => BigInt(h === '0x' ? 0 : h);
const toAddr = (h) => '0x' + h.slice(-40).toLowerCase();
const ZERO32 = '0x' + '00'.repeat(32);
const ZERO_ADDR = '0x' + '00'.repeat(20);

/**
 * Gas limits. MlDsa65Verifier.register uses ~13.9M execution gas and wallets often under-estimate it, so its limit
 * is set explicitly, but from the RPC's own eth_estimateGas: on Arbitrum-based chains (Robinhood Chain is one) the
 * limit must also cover the L1 data cost converted to L2 gas, which only the chain's estimate includes.
 * Limit = estimate + GAS_MARGIN_PERCENT, at least REGISTER_GAS_FLOOR, never above the 16,777,216 per-transaction
 * cap: if the padded estimate is above the cap, nothing is sent (GasLimitError).
 * Every other transaction is sent without a limit, so the wallet estimates it (including any L1 data cost).
 */
export const REGISTER_GAS_FLOOR = 15_000_000n;
export const TX_GAS_CAP = 16_777_216n;
export const GAS_MARGIN_PERCENT = 10n;
/** VexV2.RECOVERY_DELAY, seconds. */
export const RECOVERY_DELAY = 48n * 3600n;

export class RecoveryPendingError extends Error {
  constructor(msg) { super(msg); this.name = 'RecoveryPendingError'; }
}

export class GasLimitError extends Error {
  constructor(msg) { super(msg); this.name = 'GasLimitError'; }
}

const fmtGas = (v) => v.toLocaleString('en-US');

/**
 * Gas limit for a transaction whose RPC estimate is `estimate`: estimate + GAS_MARGIN_PERCENT (rounded up), raised
 * to `floor`. Throws GasLimitError when the padded estimate is above `cap`: refuse rather than send a transaction
 * that cannot fit.
 */
export function gasLimitFor(estimate, { floor = 0n, cap = TX_GAS_CAP } = {}) {
  const e = BigInt(estimate);
  const padded = (e * (100n + GAS_MARGIN_PERCENT) + 99n) / 100n;
  if (padded > cap) {
    throw new GasLimitError(`This transaction needs about ${fmtGas(e)} gas (${fmtGas(padded)} with a ${GAS_MARGIN_PERCENT}% margin), `
      + `above the ${fmtGas(cap)} per-transaction limit. Nothing was sent.`);
  }
  return padded < floor ? floor : padded;
}

/** eth_estimateGas for `tx` on `url`, turned into a hex gas limit by gasLimitFor(estimate, opts). */
export async function estimateGasLimit(url, { from, to, data, value }, opts) {
  const q = { to, data };
  if (from) q.from = from;
  if (value) q.value = '0x' + BigInt(value).toString(16);
  const est = BigInt(await rpc(url, 'eth_estimateGas', [q]));
  return '0x' + gasLimitFor(est, opts).toString(16);
}

// ----------------------------------------------------------------- reads

export async function isRegistered(url, mlDsaVerifier, pkHash, block = 'latest') {
  return toBig(await call(url, mlDsaVerifier, sel('isRegistered(bytes32)') + b32Hex(pkHash).slice(2), block)) !== 0n;
}

/**
 * VexV2 state at one block (a pinned number keeps all reads consistent; 'latest' is resolved first).
 * `recHighestUsed` is the highest used leaf of the CURRENT recovery key (-1 if none), from the 4 recUsedBitmap words
 * recoveryEpoch*4 .. recoveryEpoch*4+3. `pending.eta === 0n` means nothing is pending.
 */
export async function readVaultV2(url, vault, block = 'latest') {
  const at = block === 'latest' ? await rpc(url, 'eth_blockNumber', []) : block;
  const get = (sig, arg = '') => call(url, vault, sel(sig) + arg, at);
  const [nonce, mainKeyHash, recPubSeed, recRoot, epochH, recNonce, gEpoch, pend, ml, ...gs] = await Promise.all([
    get('nonce()'), get('mainKeyHash()'), get('recPubSeed()'), get('recRoot()'), get('recoveryEpoch()'),
    get('recoveryNonce()'), get('guardianEpoch()'), get('pending()'), get('mlDsaVerifier()'),
    ...[0, 1, 2].map((i) => get('guardians(uint256)', word(i))),
  ]);
  const recoveryEpoch = toBig(epochH);
  const words = await Promise.all([0n, 1n, 2n, 3n].map(async (k) => toBig(await get('recUsedBitmap(uint256)', word(recoveryEpoch * 4n + k)))));
  const p = pend.slice(2);
  return {
    vault,
    block: at,
    nonce: toBig(nonce),
    mainKeyHash: mainKeyHash.toLowerCase(),
    recPubSeed: hexToBytes(recPubSeed, 32),
    recRoot: hexToBytes(recRoot, 32),
    recoveryEpoch,
    recoveryNonce: toBig(recNonce),
    recHighestUsed: highestUsedLeaf(words),
    guardians: gs.map(toAddr),
    guardianEpoch: toBig(gEpoch),
    pending: { newMainKeyHash: '0x' + p.slice(0, 64), eta: BigInt('0x' + p.slice(64, 128)), source: Number(BigInt('0x' + p.slice(128, 192))) },
    mlDsaVerifier: toAddr(ml),
  };
}

export async function isRecoveryLeafUsed(url, vault, leaf, block = 'latest') {
  return toBig(await call(url, vault, sel('isRecoveryLeafUsed(uint256)') + word(leaf), block)) !== 0n;
}

export async function onchainDigestV2(url, vault, kind, params, block = 'latest') {
  const pad = (32 - (params.length % 32)) % 32;
  const data = sel('digest(uint8,bytes)') + word(kind) + word(64) + word(params.length) + bytesToHex(params).slice(2) + '00'.repeat(pad);
  return (await call(url, vault, data, block)).toLowerCase();
}

export async function onchainRecoveryDigest(url, vault, newMainKeyHash, block = 'latest') {
  return (await call(url, vault, sel('recoveryDigest(bytes32)') + b32Hex(newMainKeyHash).slice(2), block)).toLowerCase();
}

/**
 * V2 vault address for these arguments on `net` = {chainId, factoryV2, mlDsaVerifier, verifier} (config.js).
 * Computed locally (CREATE2, lib/create2.js); the RPC's factoryV2.predict must agree or this throws.
 */
export async function predictVaultV2(url, net, { mainKeyHash, recPubSeed, recRoot, guardians }) {
  const local = computeVaultAddressV2({
    chainId: net.chainId, factoryV2: net.factoryV2, mlDsaVerifier: net.mlDsaVerifier, recoveryVerifier: net.verifier,
    mainKeyHash, recPubSeed, recRoot, guardians,
  });
  const data = sel('predict(bytes32,bytes32,bytes32,address[3])') + [mainKeyHash, recPubSeed, recRoot].map((b) => b32Hex(b).slice(2)).join('')
    + guardians.map((a) => a.slice(2).toLowerCase().padStart(64, '0')).join('');
  const remote = toAddr(await call(url, net.factoryV2, data));
  if (remote !== local) throw new VaultAddressMismatchError(local, remote);
  return local;
}

// ----------------------------------------------------------------- main key

/** The ML-DSA-65 key pair of a main kit (FIPS 204 KeyGen from the kit seed) and its id keccak256(pk). */
export function mainKeyFromKit(kit) {
  const { pk, sk } = keygen(hexToBytes(kit.seed, 32));
  return { pk, sk, hash: keyHash(pk) };
}

/**
 * The register(pk) transaction for a main key, or null when the key is already registered (nothing to send).
 * One transaction of ~13.9M execution gas. Its explicit limit is the RPC's estimate + 10%, at least
 * REGISTER_GAS_FLOOR and at most TX_GAS_CAP (GasLimitError above the cap). `from`: the sending account, if known.
 */
export async function prepareRegistration(url, mlDsaVerifier, pk, { from } = {}) {
  if (await isRegistered(url, mlDsaVerifier, keyHash(pk))) return null;
  const tx = { to: mlDsaVerifier, data: encodeRegister(pk) };
  return { ...tx, gas: await estimateGasLimit(url, { from, ...tx }, { floor: REGISTER_GAS_FLOOR, cap: TX_GAS_CAP }) };
}

function checkGuardians(g) {
  const z = g.map((a) => a.toLowerCase() === ZERO_ADDR);
  if (z.every(Boolean)) return;
  if (z.some(Boolean) || new Set(g.map((a) => a.toLowerCase())).size !== 3) {
    throw new Error('Guardians must be all empty (disabled) or three different addresses.');
  }
}

/** Refuses a proposed main key the vault would reject (and that, if it slipped through, could not sign). */
async function checkNewMainKey(url, st, h) {
  const hex = b32Hex(h);
  if (hex === ZERO32 || !(await isRegistered(url, st.mlDsaVerifier, hex, st.block))) {
    throw new Error(`The new main key ${hex} is not registered in the ML-DSA verifier. Register it first.`);
  }
  if (hex === st.mainKeyHash) throw new Error('That key is already the main key of this vault.');
  if (await isUsedMainKey(url, st.vault, hex, st.block)) {
    throw new Error('That key was a main key of this vault before. A vault never takes back an earlier main key: make a new one.');
  }
}

/** usedMainKey(h): whether `h` was ever installed as this vault's main key (it can then never be installed again). */
export async function isUsedMainKey(url, vault, pkHash, block = 'latest') {
  return toBig(await call(url, vault, sel('usedMainKey(bytes32)') + b32Hex(pkHash).slice(2), block)) !== 0n;
}

const RECOVERY_REJECTED_TOPIC = bytesToHex(keccak_256(enc.encode('RecoveryRejected(bytes32,uint256,bytes4)')));
const REJECT_REASONS = {
  [sel('RecoveryPending()')]: 'a recovery proposal was already pending',
  [sel('KeyNotRegistered()')]: 'the new main key is not registered (or is zero)',
  [sel('SameKey()')]: 'the new main key is already the main key',
  [sel('KeyAlreadyUsed()')]: 'the new main key was a main key of this vault before',
};

/**
 * After a mined proposeRecovery: null if it made a proposal, else { leaf, reason } when the vault spent the leaf
 * without one (RecoveryRejected, for example a guardian proposal landed first).
 */
export function recoveryRejection(receipt, vault) {
  for (const log of receipt.logs || []) {
    if (log.address.toLowerCase() !== vault.toLowerCase() || log.topics[0] !== RECOVERY_REJECTED_TOPIC) continue;
    const d = log.data.replace(/^0x/, '');
    const leaf = Number(BigInt('0x' + d.slice(64, 128)));
    const selHex = '0x' + d.slice(128, 136);
    return { leaf, reason: REJECT_REASONS[selHex] ?? `error ${selHex}` };
  }
  return null;
}

/**
 * Build signed execute(kind, params, pk, sig) calldata for one main-key action. Any failure throws and nothing is
 * signed. ML-DSA keys are stateless (no leaf to burn); replay is prevented by the vault nonce.
 */
export async function prepareActionV2({ url, chainId, kit, kind, fields }) {
  validateKit(kit, { chainId, version: 2, role: 'main' });
  const roleKind = kind >= KIND_V2.SetDailyKey && kind <= KIND_V2.Unfreeze;
  // Role setters are encoded after checkMainKeyPolicy, so e.g. 9 recipients get its message, not the encoder's.
  let params = roleKind ? null : encodeParamsV2(kind, fields);
  const st = await readVaultV2(url, kit.vault);
  const key = mainKeyFromKit(kit);
  if (key.hash !== st.mainKeyHash) {
    throw new KeyMismatchError('This main-key kit is not the vault\'s current main key (it was rotated or recovered). Open the newest main kit.');
  }
  if (kind === KIND_V2.Migrate && st.pending.eta !== 0n) {
    throw new RecoveryPendingError('A recovery proposal is pending on this vault. Cancel it first (Cancel recovery), then migrate.');
  }
  if (kind === KIND_V2.RotateMain) await checkNewMainKey(url, st, fields.newMainKeyHash);
  if (kind === KIND_V2.SetGuardians) checkGuardians(fields.guardians);
  if (kind === KIND_V2.TransferETH || kind === KIND_V2.TransferERC20 || kind === KIND_V2.Migrate) {
    checkMainKeyPolicy(kind, fields, { vault: kit.vault, roles: { frozen: await readFrozen(url, kit.vault, st.block) } });
  } else if (roleKind) {
    checkMainKeyPolicy(kind, fields, { vault: kit.vault, roles: await readRolesV2(url, kit.vault, { block: st.block }) });
    params = encodeParamsV2(kind, fields);
  }

  const local = actionDigestV2({ chainId, vault: kit.vault, nonce: st.nonce, kind, params });
  const digestHex = bytesToHex(local);
  const remote = await onchainDigestV2(url, kit.vault, kind, params, st.block);
  if (remote !== digestHex) throw new DigestMismatchError(digestHex, remote);

  const sig = mlSign(key.sk, local);
  if (!mlVerify(key.pk, local, sig)) throw new Error('Signature failed self-verification against the main key. Nothing was sent.');
  return { nonce: st.nonce, digestHex, params, sig, keyHash: key.hash, calldata: encodeExecuteV2(kind, params, key.pk, sig) };
}

// ----------------------------------------------------------------- recovery key

/**
 * Build signed proposeRecovery(newMainKeyHash, wotsSig) calldata. `key` = wots.deriveKey(kit seed).
 * Steps, any failure throws and nothing is signed:
 *  1. read the vault at one block: the kit's key must be the vault's current recovery key, no proposal may be
 *     pending, and the new main key must be registered, non-zero and not the current main key;
 *  2. local recoveryDigest must equal the vault's recoveryDigest(newMainKeyHash);
 *  3. leaf = a revealed leaf that already signed this exact digest and is above the highest used recovery leaf
 *     (re-send), else the next leaf above both the kit's record and the highest used recovery leaf;
 *  4. sign, and verify the signature against the on-chain recovery key.
 * Returns `kitAfter` (leaf marked revealed): the caller must seal and save it BEFORE the calldata leaves the page.
 */
export async function prepareRecovery({ url, chainId, kit, key, newMainKeyHash }) {
  validateKit(kit, { chainId, version: 2, role: 'recovery' });
  const st = await readVaultV2(url, kit.vault);
  if (bytesToHex(st.recPubSeed) !== bytesToHex(key.pubSeed) || bytesToHex(st.recRoot) !== bytesToHex(key.root)) {
    throw new KeyMismatchError('This recovery kit is not the vault\'s current recovery key (it was replaced). Open the newest recovery kit.');
  }
  if (st.pending.eta !== 0n) {
    throw new RecoveryPendingError(`A recovery proposal (${st.pending.source === 1 ? 'recovery key' : 'guardians'}) is already pending. Nothing was signed.`);
  }
  await checkNewMainKey(url, st, newMainKeyHash);

  const local = recoveryDigest({ chainId, vault: kit.vault, recoveryNonce: st.recoveryNonce, newMainKeyHash });
  const digestHex = bytesToHex(local);
  const remote = await onchainRecoveryDigest(url, kit.vault, newMainKeyHash, st.block);
  if (remote !== digestHex) throw new DigestMismatchError(digestHex, remote);

  const used = (l) => isRecoveryLeafUsed(url, kit.vault, l, st.block);
  const retry = await findRetryLeaf(kit, digestHex, used, st.recHighestUsed);
  const leaf = retry ?? await nextLeaf(kit, used, { kind: RECOVERY_PROPOSE, highestOnchainUsed: st.recHighestUsed });
  const sig = signAction(kit, key, leaf, local, RECOVERY_PROPOSE, { pubSeed: st.recPubSeed, root: st.recRoot, highestUsed: st.recHighestUsed });
  return {
    leaf, retry: retry !== null, recoveryNonce: st.recoveryNonce, digestHex, sig,
    calldata: encodeProposeRecovery(newMainKeyHash, sig),
    kitAfter: markRevealed(kit, leaf, digestHex),
  };
}

// ----------------------------------------------------------------- reads for the screens

/** approvals(guardianEpoch, newMainKeyHash): bitmask, bit i = guardians[i] approved in that epoch. */
export async function readApprovals(url, vault, guardianEpoch, newMainKeyHash, block = 'latest') {
  return toBig(await call(url, vault, sel('approvals(uint256,bytes32)') + word(guardianEpoch) + b32Hex(newMainKeyHash).slice(2), block));
}

/** Timestamp (seconds, BigInt) of `block` (a number in hex, or 'latest'). */
export async function blockTimestamp(url, block = 'latest') {
  const b = await rpc(url, 'eth_getBlockByNumber', [block, false]);
  return BigInt(b.timestamp);
}
