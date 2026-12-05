// Pure helpers for the V2 screens: recovery countdown text, vault version detection, guardian-set input,
// approval summaries and V2 kit file names. No DOM, no wallet; network access only through injected functions.
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { parseAddress, isZeroAddress, sameAddress } from './units.js';

export const ZERO_ADDR = '0x' + '00'.repeat(20);
export const NO_GUARDIANS = Object.freeze([ZERO_ADDR, ZERO_ADDR, ZERO_ADDR]);
/** KeycoveV2.SOURCE_RECOVERY_KEY / SOURCE_GUARDIANS. */
export const SOURCE_LABEL = Object.freeze({ 1: 'the recovery key', 2: 'two guardians' });
export const sourceLabel = (s) => SOURCE_LABEL[Number(s)] || `unknown source ${s}`;

/** "0x1234abcd…9f8e7d6c" for a 32-byte hash. */
export const shortHash = (h) => {
  const s = String(h).toLowerCase();
  return s.length > 20 ? `${s.slice(0, 10)}…${s.slice(-8)}` : s;
};

/** 1 d 3 h · 3 h 5 min · 12 min · under 1 min. `sec` is a non-negative integer number of seconds. */
export function formatDuration(sec) {
  const s = Math.max(0, Math.floor(Number(sec)));
  const d = Math.floor(s / 86400);
  const hr = Math.floor((s % 86400) / 3600);
  const min = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d} d ${hr} h`;
  if (hr > 0) return `${hr} h ${min} min`;
  if (min > 0) return `${min} min`;
  return 'under 1 min';
}

/**
 * The state of a pending recovery at chain time `nowSec` (seconds, the latest block timestamp plus the time since
 * it was read). `pending` is readVaultV2().pending. finalizeRecovery is accepted from `eta` on.
 * Returns { pending: false } or { pending: true, ready, secondsLeft, text }.
 */
export function recoveryStatus(pending, nowSec) {
  if (!pending || BigInt(pending.eta) === 0n) return { pending: false };
  const left = BigInt(pending.eta) - BigInt(Math.floor(Number(nowSec)));
  if (left <= 0n) return { pending: true, ready: true, secondsLeft: 0, text: 'can be finalized now, by anyone' };
  return { pending: true, ready: false, secondsLeft: Number(left), text: `${formatDuration(Number(left))} left before anyone can finalize it` };
}

/** Chain time now, from a block timestamp read at `readAtMs` (Date.now() then). */
export const chainNow = (blockTs, readAtMs, nowMs = Date.now()) => Number(blockTs) + Math.max(0, Math.floor((nowMs - readAtMs) / 1000));

const selector = (sig) => '0x' + Array.from(keccak_256(new TextEncoder().encode(sig)).slice(0, 4), (b) => b.toString(16).padStart(2, '0')).join('');
const SEL_MAIN_KEY_HASH = selector('mainKeyHash()');
const SEL_PUB_SEED = selector('pubSeed()');
export const PROBE_SELECTORS = Object.freeze({ mainKeyHash: SEL_MAIN_KEY_HASH, pubSeed: SEL_PUB_SEED });

/**
 * Which Keycove vault lives at `addr`: 0 = no code, 1 = stage-1 Keycove (has pubSeed()), 2 = KeycoveV2 (has
 * mainKeyHash()). `deps = { hasCode(addr), call(addr, data) }`; call throws on revert. Anything else throws.
 */
export async function detectVaultVersion(addr, deps) {
  if (!(await deps.hasCode(addr))) return 0;
  const answers = async (sel) => {
    try { return /^0x[0-9a-fA-F]{64}$/.test(await deps.call(addr, sel)); } catch { return false; }
  };
  if (await answers(SEL_MAIN_KEY_HASH)) return 2;
  if (await answers(SEL_PUB_SEED)) return 1;
  throw new Error(`The contract at ${addr} is not a Keycove vault.`);
}

/**
 * Guardian input -> the address[3] for SetGuardians / create. `disable` gives three zero addresses. Otherwise three
 * distinct, non-zero, valid addresses, none of them the vault itself. Returns checksummed addresses.
 */
export function parseGuardianSet(inputs, { disable = false, vault = null } = {}) {
  if (disable) return [...NO_GUARDIANS];
  if (!Array.isArray(inputs) || inputs.length !== 3) throw new Error('Enter exactly three guardian addresses.');
  const out = inputs.map((a, i) => parseAddress(a, `Guardian ${i + 1}`));
  out.forEach((a, i) => {
    if (isZeroAddress(a)) throw new Error(`Guardian ${i + 1} is the zero address. Use "No guardians" to disable them.`);
    if (vault && sameAddress(a, vault)) throw new Error(`Guardian ${i + 1} is the vault itself.`);
  });
  if (new Set(out.map((a) => a.toLowerCase())).size !== 3) throw new Error('The three guardians must be different addresses.');
  return out;
}

export const guardiansEnabled = (g) => Array.isArray(g) && g.length === 3 && !g.every(isZeroAddress);

/** Index (0..2) of `account` among `guardians`, or -1. Zero addresses never match. */
export function guardianIndex(guardians, account) {
  if (!account || isZeroAddress(account)) return -1;
  return guardians.findIndex((g) => !isZeroAddress(g) && sameAddress(g, account));
}

/** approvals(epoch, hash) bitmask -> { approved: [bool,bool,bool], count, needed: 2 }. */
export function approvalSummary(mask) {
  const m = BigInt(mask);
  const approved = [0, 1, 2].map((i) => ((m >> BigInt(i)) & 1n) === 1n);
  return { approved, count: approved.filter(Boolean).length, needed: 2 };
}

/** A 32-byte key hash typed by a person: 0x + 64 hex, not zero. Returns it lower-case. */
export function parseKeyHash(input, what = 'New main key hash') {
  const s = String(input ?? '').trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(s)) throw new Error(`${what} must be 0x followed by 64 hex characters.`);
  if (/^0x0{64}$/.test(s)) throw new Error(`${what} is zero.`);
  return s.toLowerCase();
}

/**
 * File name for a V2 kit: role, chain, vault and key id (main: keccak256(pk); recovery: keyId(pubSeed, root)), and
 * for the recovery kit its next leaf, so the newest file sorts last and two keys never share a name.
 */
export function v2KitFilename(kit, keyIdHex, tag = '') {
  const kid = String(keyIdHex).replace(/^0x/, '').slice(0, 8).toLowerCase();
  const v = kit.vault.slice(2, 10).toLowerCase();
  if (kit.role === 'main') return `keycove-v2-main-${kit.chainId}-${v}-key${kid}${tag}.txt`;
  if (kit.role === 'recovery') return `keycove-v2-recovery-${kit.chainId}-${v}-key${kid}-leaf${kit.nextLeaf}${tag}.txt`;
  throw new TypeError('not a V2 kit');
}

/** True when `kit` (recovery) is missing a leaf that a newer copy seen in this page already revealed. */
export function isOlderRecoveryCopy(kit, seenRevealed) {
  if (!seenRevealed) return false;
  return seenRevealed.some((l) => !kit.revealed.includes(l));
}

export const KEY_REPLACED = 'This vault\'s main key was replaced on-chain. Your kit no longer controls it. '
  + 'If you did not do this (rotation in another tab or a finalized recovery), your recovery key or guardians may be compromised.';

/** Null while the session's main key is the vault's main key; otherwise the warning to show (comparison ignores case). */
export function mainKeyReplaced(sessionHash, onchainHash) {
  if (!sessionHash || !onchainHash) return null;
  return String(sessionHash).toLowerCase() === String(onchainHash).toLowerCase() ? null : KEY_REPLACED;
}
