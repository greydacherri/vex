// The V2 signing pipelines against a fake JSON-RPC vault (global fetch is replaced for these tests).
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { actionDigestV2, recoveryDigest, encodeParamsV2 } from '../lib/abi.js';
import { freshMainKit, freshRecoveryKit, bytesToHex, hexToBytes, LeafReuseError, checkSignable, RECOVERY_PROPOSE } from '../lib/signer.js';
import { deriveKey, verify as wotsVerify } from '../lib/wots.js';
import { keygen, keyHash, verifyAction as mlVerify } from '../lib/mldsa.js';
import { DigestMismatchError, KeyMismatchError } from '../lib/vault.js';
import {
  readVaultV2, prepareActionV2, prepareRecovery, prepareRegistration, mainKeyFromKit, RecoveryPendingError,
  REGISTER_GAS_FLOOR, TX_GAS_CAP, gasLimitFor, GasLimitError,
} from '../lib/vault-v2.js';

const URL_ = 'http://fake.rpc';
const CHAIN = 31337;
const VAULT = '0x' + 'ab'.repeat(20);
const ML = '0x' + 'cd'.repeat(20);
const ALICE = '0x' + '11'.repeat(20);
const ZERO32 = '0x' + '00'.repeat(32);

const mainKit = freshMainKit(CHAIN, VAULT, new Uint8Array(32).fill(1));
const MAIN = keygen(new Uint8Array(32).fill(1));
const MAIN_HASH = keyHash(MAIN.pk);
const NEXT_HASH = keyHash(keygen(new Uint8Array(32).fill(2)).pk);
const OTHER_HASH = keyHash(keygen(new Uint8Array(32).fill(3)).pk);
const recKit = freshRecoveryKit(CHAIN, VAULT, new Uint8Array(32).fill(9));
const REC = deriveKey(new Uint8Array(32).fill(9));

const sel = (s) => bytesToHex(keccak_256(new TextEncoder().encode(s)).slice(0, 4));
const w = (v) => '0x' + BigInt(v).toString(16).padStart(64, '0');
const b32 = (h) => (h instanceof Uint8Array ? bytesToHex(h) : h);

let S; // fake chain state
beforeEach(() => {
  S = {
    nonce: 4n, mainKeyHash: MAIN_HASH, recPubSeed: b32(REC.pubSeed), recRoot: b32(REC.root),
    recoveryEpoch: 2n, recoveryNonce: 1n,
    // epoch 2 = words 8..11: leaves 0 and 3 used. Epoch 0 (words 0..3) is full of bits that must be ignored.
    bitmap: { 0: (1n << 255n) | 1n, 3: 1n << 200n, 8: 0b1001n },
    guardians: [ALICE, '0x' + '22'.repeat(20), '0x' + '33'.repeat(20)], guardianEpoch: 5n,
    pending: { h: ZERO32, eta: 0n, source: 0 },
    registered: new Set([MAIN_HASH, NEXT_HASH].map((h) => h.toLowerCase())),
    usedMain: new Set([MAIN_HASH.toLowerCase()]),
    lieDigest: false, frozen: false,
    estimate: 13_900_000n, estimates: [],
  };
});

function vaultCall(data) {
  const s = data.slice(0, 10);
  const arg = (i) => '0x' + data.slice(10 + 64 * i, 74 + 64 * i);
  const table = {
    [sel('nonce()')]: () => w(S.nonce),
    [sel('mainKeyHash()')]: () => S.mainKeyHash,
    [sel('recPubSeed()')]: () => S.recPubSeed,
    [sel('recRoot()')]: () => S.recRoot,
    [sel('recoveryEpoch()')]: () => w(S.recoveryEpoch),
    [sel('recoveryNonce()')]: () => w(S.recoveryNonce),
    [sel('guardianEpoch()')]: () => w(S.guardianEpoch),
    [sel('mlDsaVerifier()')]: () => w(BigInt(ML)),
    [sel('frozen()')]: () => w(S.frozen ? 1 : 0),
    [sel('usedMainKey(bytes32)')]: () => w(S.usedMain.has(arg(0).toLowerCase()) ? 1 : 0),
    [sel('recUsedBitmap(uint256)')]: () => w(S.bitmap[Number(BigInt(arg(0)))] ?? 0n),
    [sel('guardians(uint256)')]: () => w(BigInt(S.guardians[Number(BigInt(arg(0)))])),
    [sel('pending()')]: () => S.pending.h + w(S.pending.eta).slice(2) + w(S.pending.source).slice(2),
    [sel('isRecoveryLeafUsed(uint256)')]: () => {
      const leaf = BigInt(arg(0));
      const word = S.bitmap[Number(S.recoveryEpoch * 4n + leaf / 256n)] ?? 0n;
      return w((word >> (leaf % 256n)) & 1n);
    },
    [sel('digest(uint8,bytes)')]: () => {
      const kind = Number(BigInt(arg(0)));
      const len = Number(BigInt(arg(2)));
      const params = hexToBytes('0x' + data.slice(10 + 64 * 3, 10 + 64 * 3 + len * 2));
      const d = bytesToHex(actionDigestV2({ chainId: CHAIN, vault: VAULT, nonce: S.nonce, kind, params }));
      return S.lieDigest ? w(1) : d;
    },
    [sel('recoveryDigest(bytes32)')]: () => {
      const d = bytesToHex(recoveryDigest({ chainId: CHAIN, vault: VAULT, recoveryNonce: S.recoveryNonce, newMainKeyHash: arg(0) }));
      return S.lieDigest ? w(1) : d;
    },
  };
  const f = table[s];
  if (!f) throw new Error(`fake vault: unexpected call ${s}`);
  return f();
}

globalThis.fetch = async (_url, req) => {
  const { id, method, params } = JSON.parse(req.body);
  let result;
  if (method === 'eth_blockNumber') result = '0x10';
  else if (method === 'eth_call') {
    const { to, data } = params[0];
    if (to.toLowerCase() === VAULT) result = vaultCall(data);
    else if (to.toLowerCase() === ML && data.startsWith(sel('isRegistered(bytes32)'))) {
      result = w(S.registered.has('0x' + data.slice(10)) ? 1 : 0);
    } else throw new Error(`fake rpc: unexpected eth_call to ${to}`);
  } else if (method === 'eth_estimateGas') {
    S.estimates.push(params[0]);
    result = '0x' + S.estimate.toString(16);
  } else throw new Error(`fake rpc: unexpected ${method}`);
  return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id, result }) };
};

test('readVaultV2 reads the recovery bitmap of the current recovery epoch only', async () => {
  const st = await readVaultV2(URL_, VAULT);
  assert.equal(st.recHighestUsed, 3);
  assert.equal(st.recoveryEpoch, 2n);
  assert.equal(st.nonce, 4n);
  assert.equal(st.mainKeyHash, MAIN_HASH);
  assert.equal(st.pending.eta, 0n);
  assert.deepEqual(st.guardians, S.guardians);
  assert.equal(st.mlDsaVerifier, ML);
  S.recoveryEpoch = 0n; // the old epoch's bits now count
  assert.equal((await readVaultV2(URL_, VAULT)).recHighestUsed, 3 * 256 + 200);
});

test('prepareRecovery signs with a leaf above the highest used recovery leaf and self-verifies', async () => {
  const p = await prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: NEXT_HASH });
  assert.equal(p.leaf, 4); // leaves 0 and 3 used: never the gap 1-2
  assert.equal(p.retry, false);
  assert.deepEqual(p.kitAfter.revealed, [4]);
  assert.equal(p.kitAfter.revealedDigests[4], p.digestHex);
  assert.equal(recKit.revealed.length, 0, 'input kit untouched');
  const want = bytesToHex(recoveryDigest({ chainId: CHAIN, vault: VAULT, recoveryNonce: 1n, newMainKeyHash: NEXT_HASH }));
  assert.equal(p.digestHex, want);
  assert.ok(p.calldata.startsWith(sel('proposeRecovery(bytes32,bytes)') + NEXT_HASH.slice(2)));
  assert.equal(p.calldata.length, 2 + 8 + 64 * 3 + 2496 * 2);
  assert.ok(wotsVerify(REC.pubSeed, REC.root, hexToBytes(want), p.sig));
});

test('a revealed recovery leaf is re-sent only for the same digest; another key hash gets a new leaf', async () => {
  const a = await prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: NEXT_HASH });
  // the proposal reverted (e.g. RecoveryPending): nothing changed on-chain, the leaf is burned in the kit
  const again = await prepareRecovery({ url: URL_, chainId: CHAIN, kit: a.kitAfter, key: REC, newMainKeyHash: NEXT_HASH });
  assert.equal(again.leaf, a.leaf);
  assert.equal(again.retry, true);
  S.registered.add(OTHER_HASH.toLowerCase());
  const other = await prepareRecovery({ url: URL_, chainId: CHAIN, kit: a.kitAfter, key: REC, newMainKeyHash: OTHER_HASH });
  assert.equal(other.leaf, a.leaf + 1);
  assert.equal(other.retry, false);
  assert.throws(() => checkSignable(a.kitAfter, a.leaf, other.digestHex, RECOVERY_PROPOSE, -1), LeafReuseError);
  // once the nonce moved on (another proposal landed), the old digest is gone and the leaf is never re-used
  S.recoveryNonce = 2n;
  const later = await prepareRecovery({ url: URL_, chainId: CHAIN, kit: other.kitAfter, key: REC, newMainKeyHash: NEXT_HASH });
  assert.equal(later.leaf, other.leaf + 1);
});

test('prepareRecovery refuses before signing: pending proposal, wrong key, digest mismatch, bad new key', async () => {
  S.pending = { h: NEXT_HASH, eta: 1000n, source: 2 };
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: NEXT_HASH }), RecoveryPendingError);
  S.pending = { h: ZERO32, eta: 0n, source: 0 };
  await assert.rejects(prepareRecovery({ url: URL_, chainId: 1, kit: { ...recKit, chainId: 1 }, key: REC, newMainKeyHash: NEXT_HASH }), DigestMismatchError);
  S.lieDigest = true;
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: NEXT_HASH }), DigestMismatchError);
  S.lieDigest = false;
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: OTHER_HASH }), /not registered/);
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: MAIN_HASH }), /already the main key/);
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: ZERO32 }), /not registered|zero/);
  S.usedMain.add(NEXT_HASH.toLowerCase());
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: NEXT_HASH }), /main key of this vault before/);
  S.usedMain.delete(NEXT_HASH.toLowerCase());
  S.recRoot = w(5);
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: recKit, key: REC, newMainKeyHash: NEXT_HASH }), KeyMismatchError);
  await assert.rejects(prepareRecovery({ url: URL_, chainId: CHAIN, kit: mainKit, key: REC, newMainKeyHash: NEXT_HASH }), /recovery-key kit/);
});

test('prepareActionV2 signs the cross-checked digest with ML-DSA and self-verifies', async () => {
  const p = await prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: 0, fields: { to: ALICE, amount: 5n } });
  const params = encodeParamsV2(0, { to: ALICE, amount: 5n });
  const d = actionDigestV2({ chainId: CHAIN, vault: VAULT, nonce: 4n, kind: 0, params });
  assert.equal(p.digestHex, bytesToHex(d));
  assert.equal(p.nonce, 4n);
  assert.ok(mlVerify(MAIN.pk, d, p.sig));
  assert.ok(p.calldata.startsWith(sel('execute(uint8,bytes,bytes,bytes)')));
  assert.ok(p.calldata.includes(bytesToHex(MAIN.pk).slice(2)));
  assert.equal(mainKeyFromKit(mainKit).hash, MAIN_HASH);
});

test('prepareActionV2 refuses Migrate while a recovery proposal is pending; other kinds still sign', async () => {
  S.pending = { h: NEXT_HASH, eta: 1000n, source: 1 };
  await assert.rejects(
    prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: 3, fields: { newVault: ALICE, tokens: [] } }),
    (e) => e instanceof RecoveryPendingError && /Cancel/.test(e.message),
  );
  await assert.doesNotReject(prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: 6, fields: {} }));
});

test('prepareActionV2 refuses transfers and Migrate while the vault is frozen; other kinds still sign', async () => {
  S.frozen = true;
  for (const [kind, fields] of [[0, { to: ALICE, amount: 1n }], [1, { token: ALICE, to: ALICE, amount: 1n }], [3, { newVault: ALICE, tokens: [] }]]) {
    await assert.rejects(prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind, fields }), (e) => e.name === 'PolicyError' && e.code === 'Frozen');
  }
  await assert.doesNotReject(prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: 6, fields: {} }));
  S.frozen = false;
  await assert.doesNotReject(prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: 0, fields: { to: ALICE, amount: 1n } }));
});

test('prepareActionV2 refuses: not the main key, digest mismatch, rotation to an unregistered key, wrong kit role', async () => {
  S.mainKeyHash = NEXT_HASH;
  await assert.rejects(prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: 0, fields: { to: ALICE, amount: 1n } }), KeyMismatchError);
  S.mainKeyHash = MAIN_HASH;
  await assert.rejects(prepareActionV2({ url: URL_, chainId: 1, kit: { ...mainKit, chainId: 1 }, kind: 0, fields: { to: ALICE, amount: 1n } }), DigestMismatchError);
  await assert.rejects(prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: 2, fields: { newMainKeyHash: OTHER_HASH } }), /not registered/);
  await assert.rejects(prepareActionV2({ url: URL_, chainId: CHAIN, kit: recKit, kind: 0, fields: { to: ALICE, amount: 1n } }), /main-key kit/);
});

test('gasLimitFor: estimate + 10% rounded up, raised to the floor, refused above the cap', () => {
  const opts = { floor: REGISTER_GAS_FLOOR, cap: TX_GAS_CAP };
  assert.equal(gasLimitFor(10_000_000n, opts), REGISTER_GAS_FLOOR); // below the floor -> floor
  assert.equal(gasLimitFor(13_900_000n, opts), 15_290_000n); // normal -> x1.1
  assert.equal(gasLimitFor(14_000_001n, opts), 15_400_002n); // rounded up
  assert.equal(gasLimitFor(15_252_014n, opts), 16_777_216n); // exactly the cap is allowed
  assert.throws(() => gasLimitFor(15_252_015n, opts), GasLimitError); // above the cap -> refuse
  assert.throws(() => gasLimitFor(20_000_000n, opts), /above the 16,777,216 per-transaction limit. Nothing was sent/);
  assert.equal(gasLimitFor(21_000n), 23_100n); // no floor: just the margin
});

test('prepareRegistration skips a registered key, else uses the RPC estimate + 10% (floor 15M, refused above the cap)', async () => {
  assert.equal(await prepareRegistration(URL_, ML, MAIN.pk), null);
  assert.equal(S.estimates.length, 0, 'no estimate for a registered key');
  const pk = keygen(new Uint8Array(32).fill(3)).pk;
  const tx = await prepareRegistration(URL_, ML, pk, { from: ALICE });
  assert.equal(tx.to, ML);
  assert.ok(tx.data.startsWith(sel('register(bytes)')));
  assert.equal(BigInt(tx.gas), 15_290_000n);
  assert.deepEqual(S.estimates[0], { to: ML, data: tx.data, from: ALICE });
  S.estimate = 1_000_000n; // e.g. an RPC that under-estimates
  assert.equal(BigInt((await prepareRegistration(URL_, ML, pk)).gas), REGISTER_GAS_FLOOR);
  S.estimate = 16_000_000n; // e.g. an Arbitrum-style chain adding a large L1 data component
  await assert.rejects(prepareRegistration(URL_, ML, pk), GasLimitError);
});

test('recoveryRejection reads RecoveryRejected from the receipt; null when a proposal was made', async () => {
  const { recoveryRejection } = await import('../lib/vault-v2.js');
  const topic = bytesToHex(keccak_256(new TextEncoder().encode('RecoveryRejected(bytes32,uint256,bytes4)')));
  const data = NEXT_HASH + w(7).slice(2) + sel('RecoveryPending()').slice(2).padEnd(64, '0');
  const r = recoveryRejection({ logs: [{ address: VAULT, topics: [topic], data }] }, VAULT);
  assert.deepEqual(r, { leaf: 7, reason: 'a recovery proposal was already pending' });
  assert.equal(recoveryRejection({ logs: [{ address: '0x' + '99'.repeat(20), topics: [topic], data }] }, VAULT), null);
  assert.equal(recoveryRejection({ logs: [] }, VAULT), null);
});
