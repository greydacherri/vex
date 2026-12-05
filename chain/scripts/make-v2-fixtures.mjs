// Generates chain/test/vectors/v2-fixtures.json (QVaultV2.t.sol), chain/test/vectors/v2-invariant-fixtures.json
// (QVaultV2.invariant.t.sol) and chain/test/vectors/v2-roles-invariant-fixtures.json (QVaultV2Roles.invariant.t.sol):
// ML-DSA-65 keys and signatures for the exact action digests those tests produce.
// Solidity cannot sign ML-DSA and the tests do not use ffi, so the signatures are precomputed here. Every case is
// computed independently of the contract, from the formula in the plan:
//
//   digest = keccak256(abi.encode(keccak256("QVAULT_V2_ACTION"), chainId, vault, nonce, uint8 kind, keccak256(params)))
//
// with params = abi.encode of the kind's fields. The tests deploy the vault at VAULT on chain CHAIN_ID and assert
// vault.digest(kind, params) == the case digest (and the Solidity-built params == the case params) before using a
// signature, so any drift between this file and the contract fails loudly.
//
// Recovery keys (WOTS+ Merkle, stage 1) are signed in Solidity with test/utils/SparseWotsTree.sol. SetRecovery params
// must name their (pubSeed, root), so RECOVERY_KEYS rebuilds those sparse trees here (same placeholder leaves, same
// hashing as app/lib/wots.js) and the tests assert that the Solidity tree has the same key. RECOVERY_DIGESTS are
// recovery digests computed here from the formula
//
//   keccak256(abi.encode(keccak256("QVAULT_V2_RECOVERY"), chainId, vault, recoveryNonce, newMainKeyHash))
//
// which the tests compare with vault.recoveryDigest(...).
//
// Signing is deterministic (app/lib/mldsa.js: pure ML-DSA-65, empty context), so the output is reproducible byte
// for byte. Usage: node chain/scripts/make-v2-fixtures.mjs
//
// Extending (later tasks): add a key to KEYS and/or a case to CASES. A case names its signing key, the vault nonce
// it is signed at, the kind and the params; its name is the JSON key the tests read (.cases.<name>.*).
import { writeFileSync } from 'node:fs';
import { keccak_256 } from '../app/vendor/noble-hashes/sha3.js';
import { keygen, sign, verify, keyHash } from '../app/lib/mldsa.js';

// ── Fixed environment (must match QVaultV2.t.sol) ───────────────────────────────────────────────
const CHAIN_ID = 46630n;
const VAULT = '0x7100000000000000000000000000000000000001';
const TOKEN = '0x7100000000000000000000000000000000000002'; // MockERC20
const NR_TOKEN = '0x7100000000000000000000000000000000000003'; // NoReturnERC20
const NEW_VAULT = '0x7100000000000000000000000000000000000004'; // migration target (no code)
const REENTER = '0x7100000000000000000000000000000000000005'; // re-entering receiver
const REJECT = '0x7100000000000000000000000000000000000006'; // receiver that reverts
const ALICE = '0x00000000000000000000000000000000000a11ce';
const NOCODE = '0x000000000000000000000000000000000000beef';
const G1 = '0x0000000000000000000000000000000000006001'; // guardians (ordinary addresses, pranked in the tests)
const G2 = '0x0000000000000000000000000000000000006002';
const G3 = '0x0000000000000000000000000000000000006003';
const G4 = '0x0000000000000000000000000000000000006004';
const S1 = '0x0000000000000000000000000000000000005e01'; // sentinels (ordinary addresses, pranked in the tests)
const S2 = '0x0000000000000000000000000000000000005e02';
const D1 = '0x000000000000000000000000000000000000da01'; // daily keys (ordinary addresses, pranked in the tests)
const D2 = '0x000000000000000000000000000000000000da02';
const DAILY_REENTER = '0x7100000000000000000000000000000000000008'; // daily-key contract that re-enters dailySpend
const CB_TOKEN = '0x7100000000000000000000000000000000000009'; // ERC-20 that calls the recipient back on transfer
const AGENT_REENTER = '0x710000000000000000000000000000000000000a'; // agent contract that re-enters agentSpend
const A1 = '0x000000000000000000000000000000000000a901'; // agents (ordinary addresses, pranked in the tests)
const A2 = '0x000000000000000000000000000000000000a902';
const BOB = '0x0000000000000000000000000000000000000b0b'; // further agent recipients
const CAROL = '0x000000000000000000000000000000000000ca01';
const ZERO = '0x0000000000000000000000000000000000000000';
const ETH = ZERO; // the daily key's and agents' token address for ETH

const KIND = {
  TransferETH: 0, TransferERC20: 1, RotateMain: 2, Migrate: 3, SetRecovery: 4, SetGuardians: 5, CancelRecovery: 6,
  SetDailyKey: 7, SetAgent: 8, RevokeAgent: 9, SetSentinel: 10, Unfreeze: 11,
};
const T0 = 1_700_000_000n; // block.timestamp at the start of QVaultV2.t.sol and of the roles invariant test
const DAY = 86_400n;
const ETHER = 10n ** 18n;

// ── Minimal ABI encoding (static words, dynamic address[] / uint256[]) ─────────────────────────────────
const enc = new TextEncoder();
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const concat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
function uint(v) {
  v = BigInt(v);
  if (v < 0n || v >= 1n << 256n) throw new Error('uint256 out of range');
  return Buffer.from(v.toString(16).padStart(64, '0'), 'hex');
}
function address(a) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error(`bad address ${a}`);
  return Buffer.concat([Buffer.alloc(12), Buffer.from(a.slice(2), 'hex')]);
}
function bytes32(b) {
  const buf = typeof b === 'string' ? Buffer.from(b.slice(2), 'hex') : Buffer.from(b);
  if (buf.length !== 32) throw new Error('bytes32 must be 32 bytes');
  return buf;
}
// abi.encode(address, address[]): head = (address, offset 0x40), tail = (length, items).
const encAddrAddrArray = (a, list) => concat(address(a), uint(64), uint(list.length), ...list.map(address));
// abi.encode(address, address[], uint256[]): head = (address, offset 0x60, offset of the second array), then the
// two tails (length, items) in order.
const encAddrAddrArrayUintArray = (a, list, nums) =>
  concat(
    address(a), uint(96), uint(96 + 32 * (1 + list.length)),
    uint(list.length), ...list.map(address),
    uint(nums.length), ...nums.map(uint),
  );
// abi.encode(address, address, address[], uint256, uint64): head = (address, address, offset 0xa0, uint256, uint64),
// then the array tail (length, items).
const encAgent = (agent, token, list, limit, expiry) =>
  concat(address(agent), address(token), uint(160), uint(limit), uint(expiry), uint(list.length), ...list.map(address));

const P = {
  TransferETH: (to, amount) => concat(address(to), uint(amount)),
  TransferERC20: (token, to, amount) => concat(address(token), address(to), uint(amount)),
  RotateMain: (h) => bytes32(h),
  Migrate: (newVault, tokens) => encAddrAddrArray(newVault, tokens),
  SetRecovery: (pubSeed, root) => concat(bytes32(pubSeed), bytes32(root)),
  SetGuardians: (g) => {
    if (g.length !== 3) throw new Error('SetGuardians takes exactly three addresses');
    return concat(...g.map(address)); // address[3] is static: three words, no offset
  },
  CancelRecovery: () => Buffer.alloc(0),
  SetDailyKey: (key, tokens, limits) => encAddrAddrArrayUintArray(key, tokens, limits),
  SetAgent: (agent, token, recipients, limit, expiry) => {
    if (BigInt(expiry) >= 1n << 64n) throw new Error('expiry must fit uint64');
    return encAgent(agent, token, recipients, limit, expiry);
  },
  RevokeAgent: (agent) => address(agent),
  SetSentinel: (s) => address(s),
  Unfreeze: () => Buffer.alloc(0),
};

const ACTION_TAG = keccak_256(enc.encode('QVAULT_V2_ACTION'));
const actionDigest = (nonce, kind, params) =>
  Buffer.from(keccak_256(concat(ACTION_TAG, uint(CHAIN_ID), address(VAULT), uint(nonce), uint(kind), keccak_256(params))));

const RECOVERY_TAG = keccak_256(enc.encode('QVAULT_V2_RECOVERY'));
const recoveryDigest = (recoveryNonce, newMainKeyHash) =>
  Buffer.from(keccak_256(concat(RECOVERY_TAG, uint(CHAIN_ID), address(VAULT), uint(recoveryNonce), bytes32(newMainKeyHash))));

// ── Sparse WOTS+ Merkle trees (mirror of test/utils/SparseWotsTree.sol, hashing as app/lib/wots.js) ──
const W_LEN = 67;
const W_MAX = 15;
const W_H = 10;
const W_LEAVES = 1024;
const u32 = (v) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v);
  return b;
};
const kc = (...parts) => Buffer.from(keccak_256(concat(...parts)));
function wotsLeafPk(seed, pubSeed, leaf) {
  const ends = [];
  for (let i = 0; i < W_LEN; i++) {
    let x = kc(seed, u32(leaf), u32(i)); // secret key
    for (let j = 0; j < W_MAX; j++) x = kc(pubSeed, u32(leaf), u32(i), u32(j), x);
    ends.push(x);
  }
  return kc(pubSeed, u32(leaf), ...ends);
}
// Placeholder leaf keccak256(abi.encode("unused", i)): string offset 0x40, i, length 6, "unused" right-padded.
const unusedLeaf = (i) => kc(uint(64), uint(i), uint(6), Buffer.concat([Buffer.from('unused'), Buffer.alloc(26)]));
function sparseKey(seed, realLeaves) {
  const pubSeed = kc(enc.encode('QVAULT-PUBSEED'), seed);
  let level = [];
  for (let i = 0; i < W_LEAVES; i++) level.push(realLeaves.includes(i) ? wotsLeafPk(seed, pubSeed, i) : unusedLeaf(i));
  for (let lv = 1; lv <= W_H; lv++) {
    const next = [];
    for (let k = 0; k < level.length / 2; k++) next.push(kc(pubSeed, Buffer.from([lv]), u32(k), level[2 * k], level[2 * k + 1]));
    level = next;
  }
  return { pubSeed, root: level[0] };
}

// ── Keys (FIPS 204 KeyGen from fixed 32-byte seeds) ──────────────────────────────────────────────
//   main          the vault's initial main key (registered in setUp)
//   next          a second key (registered in setUp): RotateMain / recovery target, and a "wrong key" signer
//   unregistered  never registered: RotateMain or recovery to it must fail
//   third         a third registered key: second recovery target, and a main key in the invariant test
const KEYS = {};
for (const name of ['main', 'next', 'unregistered', 'third']) {
  const seed = Buffer.from(keccak_256(enc.encode(`QVAULT-V2-TEST-KEY-${name}`)));
  const { pk, sk } = keygen(seed);
  KEYS[name] = { seed, pk, sk, pkHash: keyHash(pk) };
}

// ── Recovery keys (sparse WOTS+ Merkle trees: only the listed leaves can sign) ───────────────────
//   rec0  the vault's initial recovery key in QVaultV2.t.sol
//   rec1  installed with SetRecovery
const RECOVERY_KEYS = {
  rec0: { realLeaves: [0, 1, 2, 3, 1023] },
  rec1: { realLeaves: [0, 1] },
};
for (const [name, r] of Object.entries(RECOVERY_KEYS)) {
  r.seed = Buffer.from(keccak_256(enc.encode(`QVAULT-V2-TEST-RECOVERY-${name}`)));
  Object.assign(r, sparseKey(r.seed, r.realLeaves));
}
const REC0 = RECOVERY_KEYS.rec0;
const REC1 = RECOVERY_KEYS.rec1;
const Z32 = Buffer.alloc(32);

// ── Daily-key policies (kind 7) ───────────────────────────────────────────────────────────────────
//   DAILY_A   D1 may spend 1 ETH, 50 TOKEN and 30 NR_TOKEN per day
//   DAILY_8   eight distinct tokens (the maximum); DAILY_8_OTHER eight others (a replacement clears 8, writes 8)
const DAILY_A = [[ETH, TOKEN, NR_TOKEN], [ETHER, 50n * ETHER, 30n * ETHER]];
const tokenAt = (prefix, i) => '0x' + '0'.repeat(36) + prefix + i.toString(16).padStart(2, '0');
const DAILY_8 = [ETH, TOKEN, NR_TOKEN, CB_TOKEN, ...[1, 2, 3, 4].map((i) => tokenAt('71', i))];
const DAILY_8_OTHER = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => tokenAt('72', i));
const DAILY_8_LIMITS = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => BigInt(i) * ETHER);

// ── Agent policies (kinds 8-9) ────────────────────────────────────────────────────────────────────
//   AGENT_A    A1 may send 50 TOKEN per day to ALICE or BOB until EXP
//   AGENT_ETH  A2 may send 1 ETH per day to ALICE until EXP
//   SLOT(i)    agent 0xa910 + i may send (i + 1) TOKEN per day to ALICE (slots 0-7 fill the eight places; 8 is a ninth)
//   R8 / R8_OTHER  eight recipients (the maximum) and eight others; R9 one too many
const EXP = T0 + 30n * DAY;
const AGENT_A = [A1, TOKEN, [ALICE, BOB], 50n * ETHER, EXP];
const AGENT_ETH = [A2, ETH, [ALICE], ETHER, EXP];
const slotAgent = (i) => '0x' + '0'.repeat(36) + (0xa910 + i).toString(16);
const SLOT = (i) => [slotAgent(i), TOKEN, [ALICE], BigInt(i + 1) * ETHER, EXP];
const R8 = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => tokenAt('ac', i));
const R8_OTHER = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => tokenAt('ad', i));
const R9 = [...R8, ALICE];
const setAgent = (nonce, ...policy) => ({ key: 'main', nonce, kind: KIND.SetAgent, params: P.SetAgent(...policy) });
const revokeAgent = (nonce, agent) => ({ key: 'main', nonce, kind: KIND.RevokeAgent, params: P.RevokeAgent(agent) });

// ── Cases: { key, nonce, kind, params } ─────────────────────────────────────────────────────────
const CASES = {
  eth_transfer: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(ALICE, (3n * ETHER) / 2n) },
  eth_transfer_n1: { key: 'main', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, 2n * ETHER) },
  eth_transfer_by_next: { key: 'next', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(ALICE, (3n * ETHER) / 2n) },
  eth_too_much: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(ALICE, 11n * ETHER) },
  eth_rejected: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(REJECT, ETHER) },
  eth_reenter: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(REENTER, ETHER) },
  erc20_transfer: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(TOKEN, ALICE, 40n * ETHER) },
  erc20_noreturn: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(NR_TOKEN, ALICE, 25n * ETHER) },
  erc20_nocode: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(NOCODE, ALICE, 1n) },
  erc20_insufficient: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(TOKEN, ALICE, 1000n * ETHER) },
  rotate_next: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(KEYS.next.pkHash) },
  rotate_unregistered: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(KEYS.unregistered.pkHash) },
  rotate_same: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(KEYS.main.pkHash) },
  rotate_zero: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(Buffer.alloc(32)) },
  main_after_rotate: { key: 'main', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  next_after_rotate: { key: 'next', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  migrate: { key: 'main', nonce: 0, kind: KIND.Migrate, params: P.Migrate(NEW_VAULT, [TOKEN, NR_TOKEN]) },
  migrate_nocode: { key: 'main', nonce: 0, kind: KIND.Migrate, params: P.Migrate(NEW_VAULT, [NOCODE]) },
  // Recovery management (kinds 4-6)
  cancel_n0: { key: 'main', nonce: 0, kind: KIND.CancelRecovery, params: P.CancelRecovery() },
  cancel_n1: { key: 'main', nonce: 1, kind: KIND.CancelRecovery, params: P.CancelRecovery() },
  cancel_by_next_n0: { key: 'next', nonce: 0, kind: KIND.CancelRecovery, params: P.CancelRecovery() },
  set_guardians_n0: { key: 'main', nonce: 0, kind: KIND.SetGuardians, params: P.SetGuardians([G1, G2, G4]) },
  set_guardians_same_n0: { key: 'main', nonce: 0, kind: KIND.SetGuardians, params: P.SetGuardians([G1, G2, G3]) },
  set_guardians_none_n0: { key: 'main', nonce: 0, kind: KIND.SetGuardians, params: P.SetGuardians([ZERO, ZERO, ZERO]) },
  set_guardians_dup_n0: { key: 'main', nonce: 0, kind: KIND.SetGuardians, params: P.SetGuardians([G1, G2, G1]) },
  set_guardians_dup2_n0: { key: 'main', nonce: 0, kind: KIND.SetGuardians, params: P.SetGuardians([G4, G4, G3]) },
  set_guardians_zero_n0: { key: 'main', nonce: 0, kind: KIND.SetGuardians, params: P.SetGuardians([G1, ZERO, G3]) },
  set_guardians_zero2_n0: { key: 'main', nonce: 0, kind: KIND.SetGuardians, params: P.SetGuardians([ZERO, ZERO, G3]) },
  set_recovery_rec1_n0: { key: 'main', nonce: 0, kind: KIND.SetRecovery, params: P.SetRecovery(REC1.pubSeed, REC1.root) },
  set_recovery_rec1_n1: { key: 'main', nonce: 1, kind: KIND.SetRecovery, params: P.SetRecovery(REC1.pubSeed, REC1.root) },
  set_recovery_rec0_n0: { key: 'main', nonce: 0, kind: KIND.SetRecovery, params: P.SetRecovery(REC0.pubSeed, REC0.root) },
  set_recovery_rec0_n1: { key: 'main', nonce: 1, kind: KIND.SetRecovery, params: P.SetRecovery(REC0.pubSeed, REC0.root) },
  set_recovery_zero_seed_n0: { key: 'main', nonce: 0, kind: KIND.SetRecovery, params: P.SetRecovery(Z32, REC1.root) },
  set_recovery_zero_root_n0: { key: 'main', nonce: 0, kind: KIND.SetRecovery, params: P.SetRecovery(REC1.pubSeed, Z32) },
  // Sentinel and freeze (kinds 10-11). The tests install sentinel S1 at nonce 0 and freeze, so most cases are at n1.
  set_sentinel_n0: { key: 'main', nonce: 0, kind: KIND.SetSentinel, params: P.SetSentinel(S1) },
  set_sentinel_s2_n1: { key: 'main', nonce: 1, kind: KIND.SetSentinel, params: P.SetSentinel(S2) },
  set_sentinel_zero_n1: { key: 'main', nonce: 1, kind: KIND.SetSentinel, params: P.SetSentinel(ZERO) },
  set_sentinel_zero_n2: { key: 'main', nonce: 2, kind: KIND.SetSentinel, params: P.SetSentinel(ZERO) },
  unfreeze_n0: { key: 'main', nonce: 0, kind: KIND.Unfreeze, params: P.Unfreeze() },
  unfreeze_n1: { key: 'main', nonce: 1, kind: KIND.Unfreeze, params: P.Unfreeze() },
  unfreeze_n3: { key: 'main', nonce: 3, kind: KIND.Unfreeze, params: P.Unfreeze() },
  unfreeze_by_next_n1: { key: 'next', nonce: 1, kind: KIND.Unfreeze, params: P.Unfreeze() },
  // Spends attempted while frozen (refused), and after Unfreeze (accepted).
  frozen_eth_n1: { key: 'main', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  frozen_erc20_n1: { key: 'main', nonce: 1, kind: KIND.TransferERC20, params: P.TransferERC20(TOKEN, ALICE, 40n * ETHER) },
  frozen_migrate_n1: { key: 'main', nonce: 1, kind: KIND.Migrate, params: P.Migrate(NEW_VAULT, [TOKEN, NR_TOKEN]) },
  frozen_eth_by_next_n1: { key: 'next', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  eth_n2: { key: 'main', nonce: 2, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  erc20_n2: { key: 'main', nonce: 2, kind: KIND.TransferERC20, params: P.TransferERC20(TOKEN, ALICE, 40n * ETHER) },
  eth_by_next_n2: { key: 'next', nonce: 2, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  // Settings changes while frozen (accepted; kinds 4 and 6 at n1 are set_recovery_rec1_n1 and cancel_n1).
  rotate_next_n1: { key: 'main', nonce: 1, kind: KIND.RotateMain, params: P.RotateMain(KEYS.next.pkHash) },
  set_guardians_n1: { key: 'main', nonce: 1, kind: KIND.SetGuardians, params: P.SetGuardians([G1, G2, G4]) },
  // Daily key (kind 7).
  daily_a_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, ...DAILY_A) },
  daily_a_n1: { key: 'main', nonce: 1, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, ...DAILY_A) },
  daily_a_n2: { key: 'main', nonce: 2, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, ...DAILY_A) },
  daily_d2_n1: { key: 'main', nonce: 1, kind: KIND.SetDailyKey, params: P.SetDailyKey(D2, ...DAILY_A) },
  daily_token_only_n1: { key: 'main', nonce: 1, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [TOKEN], [50n * ETHER]) },
  daily_lower_n1: { key: 'main', nonce: 1, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [ETH], [ETHER / 4n]) },
  daily_off_n1: { key: 'main', nonce: 1, kind: KIND.SetDailyKey, params: P.SetDailyKey(ZERO, [], []) },
  daily_reenter_n0: {
    key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(DAILY_REENTER, [ETH, CB_TOKEN], [ETHER, 50n * ETHER]),
  },
  daily_nocode_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [NOCODE], [ETHER]) },
  daily_8_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, DAILY_8, DAILY_8_LIMITS) },
  daily_8_other_n1: { key: 'main', nonce: 1, kind: KIND.SetDailyKey, params: P.SetDailyKey(D2, DAILY_8_OTHER, DAILY_8_LIMITS) },
  // Refused policies (BadPolicy), each validly signed at nonce 0.
  daily_bad_dup_n0: {
    key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [TOKEN, ETH, TOKEN], [ETHER, ETHER, ETHER]),
  },
  daily_bad_dup_eth_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [ETH, ETH], [ETHER, ETHER]) },
  daily_bad_len_short_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [ETH, TOKEN], [ETHER]) },
  daily_bad_len_long_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [ETH], [ETHER, ETHER]) },
  daily_bad_9_n0: {
    key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [...DAILY_8, ALICE], [...DAILY_8_LIMITS, ETHER]),
  },
  daily_bad_zero_limit_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(D1, [ETH, TOKEN], [ETHER, 0n]) },
  daily_bad_off_with_tokens_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(ZERO, [ETH], [ETHER]) },
  // Freeze interplay: sentinel S1 at nonce 1 (after daily_a_n0), Unfreeze at nonce 2.
  set_sentinel_n1: { key: 'main', nonce: 1, kind: KIND.SetSentinel, params: P.SetSentinel(S1) },
  unfreeze_n2: { key: 'main', nonce: 2, kind: KIND.Unfreeze, params: P.Unfreeze() },
  // Daily key at the vault's own address: a dead role, refused (BadPolicy).
  daily_bad_self_n0: { key: 'main', nonce: 0, kind: KIND.SetDailyKey, params: P.SetDailyKey(VAULT, [ETH], [ETHER]) },
  // Agents (kinds 8-9).
  agent_a_n0: setAgent(0, ...AGENT_A),
  agent_a_n1: setAgent(1, ...AGENT_A),
  agent_a_n2: setAgent(2, ...AGENT_A),
  agent_eth_n0: setAgent(0, ...AGENT_ETH),
  agent_eth_n1: setAgent(1, ...AGENT_ETH),
  agent_eth_n2: setAgent(2, ...AGENT_ETH),
  agent_a_carol_n1: setAgent(1, A1, TOKEN, [CAROL], 50n * ETHER, EXP),
  agent_a_low_n1: setAgent(1, A1, TOKEN, [ALICE, BOB], 10n * ETHER, EXP),
  agent_a_as_eth_n1: setAgent(1, A1, ETH, [ALICE], ETHER, EXP),
  agent_min_exp_n0: setAgent(0, A1, TOKEN, [ALICE], 50n * ETHER, T0 + 1n),
  revoke_a1_n0: revokeAgent(0, A1),
  revoke_a1_n1: revokeAgent(1, A1),
  revoke_a1_n2: revokeAgent(2, A1),
  // Eight agents fill every place; a ninth is refused until a revoke frees one; re-setting a listed agent is fine.
  ...Object.fromEntries([0, 1, 2, 3, 4, 5, 6, 7, 8].map((i) => [`agent_slot${i}_n${i}`, setAgent(i, ...SLOT(i))])),
  agent_slot8_n9: setAgent(9, ...SLOT(8)),
  agent_slot0_again_n8: setAgent(8, slotAgent(0), ETH, [BOB], ETHER, EXP),
  revoke_slot3_n8: revokeAgent(8, slotAgent(3)),
  // An agent contract that pays itself and re-enters agentSpend (ETH receive hook, token callback).
  agent_reenter_eth_n0: setAgent(0, AGENT_REENTER, ETH, [AGENT_REENTER], ETHER, EXP),
  agent_reenter_cb_n0: setAgent(0, AGENT_REENTER, CB_TOKEN, [AGENT_REENTER], 50n * ETHER, EXP),
  // Eight recipients (the maximum), then eight others (the replacement clears 8, writes 8).
  agent_8r_n0: setAgent(0, A1, TOKEN, R8, 50n * ETHER, EXP),
  agent_8r_other_n1: setAgent(1, A1, TOKEN, R8_OTHER, 50n * ETHER, EXP),
  // Refused agent policies (BadPolicy), each validly signed at nonce 0.
  agent_bad_exp_now_n0: setAgent(0, A1, TOKEN, [ALICE], ETHER, T0),
  agent_bad_exp_past_n0: setAgent(0, A1, TOKEN, [ALICE], ETHER, T0 - 1n),
  agent_bad_exp_zero_n0: setAgent(0, A1, TOKEN, [ALICE], ETHER, 0n),
  agent_bad_zero_rcpt_n0: setAgent(0, A1, TOKEN, [ALICE, ZERO], ETHER, EXP),
  agent_bad_vault_rcpt_n0: setAgent(0, A1, TOKEN, [ALICE, VAULT], ETHER, EXP),
  agent_bad_dup_rcpt_n0: setAgent(0, A1, TOKEN, [ALICE, BOB, ALICE], ETHER, EXP),
  agent_bad_no_rcpt_n0: setAgent(0, A1, TOKEN, [], ETHER, EXP),
  agent_bad_9_rcpt_n0: setAgent(0, A1, TOKEN, R9, ETHER, EXP),
  agent_bad_zero_limit_n0: setAgent(0, A1, TOKEN, [ALICE], 0n, EXP),
  agent_bad_zero_agent_n0: setAgent(0, ZERO, TOKEN, [ALICE], ETHER, EXP),
  agent_bad_self_agent_n0: setAgent(0, VAULT, TOKEN, [ALICE], ETHER, EXP),
};

// ── Recovery digests computed from the formula (checked against vault.recoveryDigest) ─────────────
const RECOVERY_DIGESTS = {
  rn0_next: { recoveryNonce: 0, newMainKeyHash: KEYS.next.pkHash },
  rn1_third: { recoveryNonce: 1, newMainKeyHash: KEYS.third.pkHash },
  rn7_zero: { recoveryNonce: 7, newMainKeyHash: hex(Z32) },
};

// ── Invariant test (v2-invariant-fixtures.json): for each main key and nonce < INV_NONCES, the five main-key
// actions the handler may submit: a small ETH spend, CancelRecovery, RotateMain to the next key in the cycle
// main -> next -> third -> main, SetGuardians(INV_GUARDIANS[n % 3]) and SetRecovery(inv_rec_n<n>). A recovery key
// is tied to the nonce it is installed at, so each is installed at most once (never KeyAlreadyUsed).
const INV_NONCES = 6;
const INV_KEYS = ['main', 'next', 'third'];
const INV_SPEND = ETHER / 100n;
const INV_GUARDIANS = [
  [G2, G3, G4],
  [G4, G1, G3],
  [ZERO, ZERO, ZERO], // disabled
];
const INV_REC_LEAVES = [0, 1, 2, 3, 4, 5];
const INV_RECOVERY_KEYS = {};
for (let n = 0; n < INV_NONCES; n++) {
  const seed = Buffer.from(keccak_256(enc.encode(`QVAULT-V2-TEST-INV-RECOVERY-${n}`)));
  INV_RECOVERY_KEYS[`inv_rec_n${n}`] = { seed, realLeaves: INV_REC_LEAVES, ...sparseKey(seed, INV_REC_LEAVES) };
}
const INV_CASES = {};
for (const [i, key] of INV_KEYS.entries()) {
  const rotateTo = KEYS[INV_KEYS[(i + 1) % INV_KEYS.length]].pkHash;
  for (let n = 0; n < INV_NONCES; n++) {
    const r = INV_RECOVERY_KEYS[`inv_rec_n${n}`];
    INV_CASES[`${key}_spend_n${n}`] = { key, nonce: n, kind: KIND.TransferETH, params: P.TransferETH(ALICE, INV_SPEND) };
    INV_CASES[`${key}_cancel_n${n}`] = { key, nonce: n, kind: KIND.CancelRecovery, params: P.CancelRecovery() };
    INV_CASES[`${key}_rotate_n${n}`] = { key, nonce: n, kind: KIND.RotateMain, params: P.RotateMain(rotateTo) };
    INV_CASES[`${key}_setguardians_n${n}`] = { key, nonce: n, kind: KIND.SetGuardians, params: P.SetGuardians(INV_GUARDIANS[n % 3]) };
    INV_CASES[`${key}_setrecovery_n${n}`] = { key, nonce: n, kind: KIND.SetRecovery, params: P.SetRecovery(r.pubSeed, r.root) };
  }
}

const keys = {};
for (const [name, k] of Object.entries(KEYS)) keys[name] = { seed: hex(k.seed), pk: hex(k.pk), pkHash: k.pkHash };

function signCases(table) {
  const out = {};
  for (const [name, c] of Object.entries(table)) {
    const k = KEYS[c.key];
    if (!k) throw new Error(`${name}: unknown key ${c.key}`);
    const d = actionDigest(c.nonce, c.kind, c.params);
    const sig = sign(k.sk, d);
    if (!verify(k.pk, d, sig)) throw new Error(`${name}: self-check failed`);
    out[name] = { key: c.key, nonce: c.nonce, kind: c.kind, params: hex(c.params), digest: hex(d), sig: hex(sig) };
  }
  return out;
}

const recKeysJson = (table) => {
  const o = {};
  for (const [name, r] of Object.entries(table)) {
    o[name] = { seed: hex(r.seed), realLeaves: r.realLeaves, pubSeed: hex(r.pubSeed), root: hex(r.root) };
  }
  return o;
};
const recoveryKeys = recKeysJson(RECOVERY_KEYS);
const recoveryDigests = {};
for (const [name, r] of Object.entries(RECOVERY_DIGESTS)) {
  recoveryDigests[name] = { ...r, digest: hex(recoveryDigest(r.recoveryNonce, r.newMainKeyHash)) };
}

const common = {
  generator: 'chain/scripts/make-v2-fixtures.mjs (app/lib/mldsa.js: pure ML-DSA-65, empty context, deterministic)',
  digest: 'keccak256(abi.encode(keccak256("QVAULT_V2_ACTION"), chainId, vault, nonce, uint8 kind, keccak256(params)))',
  seeds: 'keccak256("QVAULT-V2-TEST-KEY-<name>") (FIPS 204 KeyGen seed xi)',
  chainId: Number(CHAIN_ID),
  vault: VAULT,
};

const out = {
  ...common,
  recoveryDigest: 'keccak256(abi.encode(keccak256("QVAULT_V2_RECOVERY"), chainId, vault, recoveryNonce, newMainKeyHash))',
  recoverySeeds: 'keccak256("QVAULT-V2-TEST-RECOVERY-<name>"); sparse tree as test/utils/SparseWotsTree.sol builds it',
  keys,
  recoveryKeys,
  recoveryDigests,
  cases: signCases(CASES),
};
writeFileSync(new URL('../test/vectors/v2-fixtures.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log(`wrote v2-fixtures.json: ${Object.keys(keys).length} keys, ${Object.keys(out.cases).length} cases`);

const inv = {
  ...common,
  nonces: INV_NONCES,
  mainKeys: INV_KEYS,
  spend: INV_SPEND.toString(),
  guardianSets: INV_GUARDIANS,
  recoveryKeys: recKeysJson(INV_RECOVERY_KEYS),
  cases: signCases(INV_CASES),
};
writeFileSync(new URL('../test/vectors/v2-invariant-fixtures.json', import.meta.url), JSON.stringify(inv, null, 1) + '\n');
console.log(`wrote v2-invariant-fixtures.json: ${Object.keys(inv.cases).length} cases`);

// ── Roles invariant test (v2-roles-invariant-fixtures.json). Setup (main key, nonces 0-3): sentinel S1, then
// ROLES_ACTIONS 4, 8 and 10 (daily key D1, agent A1 on TOKEN, agent A2 on ETH), so every run starts with live roles.
// Then, for each of the two main keys (guardian recovery swaps main <-> next, without touching the nonce) and each
// nonce ROLES_FIRST..ROLES_FIRST + ROLES_NONCES - 1, the ROLES_ACTIONS below. Stored as flat arrays (one JSON parse
// each), index (keyIndex * ROLES_NONCES + nonce - ROLES_FIRST) * ROLES_ACTIONS + action.
const ROLES_SETUP_ACTIONS = [4, 8, 10];
const ROLES_FIRST = 1 + ROLES_SETUP_ACTIONS.length;
const ROLES_NONCES = 10;
const ROLES_KEYS = ['main', 'next'];
const FAR = T0 + 1000n * DAY;
const SHORT = T0 + 4n * DAY; // A2 expires during a run
const ROLES_ACTIONS = [
  [KIND.TransferETH, P.TransferETH(ALICE, ETHER / 20n)],
  [KIND.TransferERC20, P.TransferERC20(TOKEN, ALICE, 5n * ETHER)],
  [KIND.Migrate, P.Migrate(NEW_VAULT, [TOKEN])],
  [KIND.Unfreeze, P.Unfreeze()],
  [KIND.SetDailyKey, P.SetDailyKey(D1, [ETH, TOKEN], [ETHER, 50n * ETHER])],
  [KIND.SetDailyKey, P.SetDailyKey(D1, [ETH], [ETHER / 4n])], // same key, lower ETH limit, no TOKEN limit
  [KIND.SetDailyKey, P.SetDailyKey(D2, [ETH, TOKEN], [ETHER / 2n, 20n * ETHER])],
  [KIND.SetDailyKey, P.SetDailyKey(ZERO, [], [])],
  [KIND.SetAgent, P.SetAgent(A1, TOKEN, [ALICE, BOB], 30n * ETHER, FAR)],
  [KIND.SetAgent, P.SetAgent(A1, ETH, [ALICE], (4n * ETHER) / 10n, FAR)], // same agent, other token
  [KIND.SetAgent, P.SetAgent(A2, ETH, [BOB, CAROL], (3n * ETHER) / 10n, SHORT)],
  [KIND.RevokeAgent, P.RevokeAgent(A1)],
  [KIND.RevokeAgent, P.RevokeAgent(A2)],
];
const rolesSetup = { 0: { key: 'main', nonce: 0, kind: KIND.SetSentinel, params: P.SetSentinel(S1) } };
for (const [i, a] of ROLES_SETUP_ACTIONS.entries()) {
  const [kind, params] = ROLES_ACTIONS[a];
  rolesSetup[i + 1] = { key: 'main', nonce: i + 1, kind, params };
}
const rolesTable = {};
for (const [k, key] of ROLES_KEYS.entries()) {
  for (let i = 0; i < ROLES_NONCES; i++) {
    for (const [a, [kind, params]] of ROLES_ACTIONS.entries()) {
      rolesTable[`${(k * ROLES_NONCES + i) * ROLES_ACTIONS.length + a}`] = { key, nonce: ROLES_FIRST + i, kind, params };
    }
  }
}
const rolesSigned = signCases(rolesTable);
const rolesCount = ROLES_KEYS.length * ROLES_NONCES * ROLES_ACTIONS.length;
const flat = (field) => Array.from({ length: rolesCount }, (_, i) => rolesSigned[`${i}`][field]);
const roles = {
  ...common,
  layout: 'index = (keyIndex * nonces + nonce - firstNonce) * actions + action',
  firstNonce: ROLES_FIRST,
  nonces: ROLES_NONCES,
  actions: ROLES_ACTIONS.length,
  mainKeys: ROLES_KEYS,
  setupActions: ROLES_SETUP_ACTIONS,
  setup: Object.values(signCases(rolesSetup)),
  kinds: flat('kind'),
  params: flat('params'),
  sigs: flat('sig'),
};
writeFileSync(new URL('../test/vectors/v2-roles-invariant-fixtures.json', import.meta.url), JSON.stringify(roles, null, 1) + '\n');
console.log(`wrote v2-roles-invariant-fixtures.json: ${rolesCount} cases + ${roles.setup.length} setup cases`);
