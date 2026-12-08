import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  nextLeaf, markRevealed, checkSignable, findRetryLeaf, leavesLeft, validateKit, signAction,
  highestUsedLeaf, freshKit,
  LeafExhaustedError, LeafReuseError, KitInvalidError, LAST_LEAF,
} from '../lib/signer.js';
import { deriveKey } from '../lib/wots.js';

const D1 = '0x' + '11'.repeat(32);
const D2 = '0x' + '22'.repeat(32);
const VAULT = '0x' + 'ab'.repeat(20);

function kit(over = {}) {
  return {
    v: 1, chainId: 31337, vault: VAULT, seed: '07'.repeat(32),
    nextLeaf: 0, revealed: [], revealedDigests: {}, ...over,
  };
}
const usedSet = (s) => async (leaf) => s.has(leaf);
const hi = (arr) => Math.max(-1, ...arr);
/** nextLeaf with the on-chain view given as the list of used leaves. */
const next = (k, arr, kind) => nextLeaf(k, usedSet(new Set(arr)), { highestOnchainUsed: hi(arr), ...(kind === undefined ? {} : { kind }) });

test('signer never reuses a revealed leaf', async () => {
  // revealed [0,1] but the chain only saw leaf 0 used (leaf 1's tx never landed)
  const k = kit({ nextLeaf: 1, revealed: [0, 1], revealedDigests: { 0: D1, 1: D2 } });
  assert.equal(await next(k, [0]), 2);
});

test('nextLeaf honours kit.nextLeaf and skips leaves used on-chain', async () => {
  assert.equal(await next(kit({ nextLeaf: 5 }), []), 5);
  assert.equal(await next(kit({ nextLeaf: 5 }), [5, 6]), 7);
  // a kit restored from an old backup: chain knows more than the kit
  assert.equal(await next(kit(), [0, 1, 2]), 3);
});

test('retrying leaf 1 with its stored digest is allowed, with another digest throws', () => {
  const k = kit({ nextLeaf: 2, revealed: [0, 1], revealedDigests: { 0: D1, 1: D2 } });
  assert.doesNotThrow(() => checkSignable(k, 1, D2, 0));
  assert.doesNotThrow(() => checkSignable(k, 1, D2.toUpperCase().replace('0X', '0x'), 0));
  assert.throws(() => checkSignable(k, 1, D1, 0), LeafReuseError);
  // a revealed leaf without a stored digest can never be signed again
  const k2 = kit({ nextLeaf: 2, revealed: [0, 1], revealedDigests: { 0: D1 } });
  assert.throws(() => checkSignable(k2, 1, D2, 0), LeafReuseError);
});

test('findRetryLeaf returns the revealed leaf for the same digest only if unused on-chain', async () => {
  const k = kit({ nextLeaf: 2, revealed: [0, 1], revealedDigests: { 0: D1, 1: D2 } });
  assert.equal(await findRetryLeaf(k, D2, usedSet(new Set([0])), hi([0])), 1);
  assert.equal(await findRetryLeaf(k, D2, usedSet(new Set([0, 1])), hi([0, 1])), null);
  assert.equal(await findRetryLeaf(k, '0x' + '33'.repeat(32), usedSet(new Set()), hi([])), null);
});

test('leaf 1023 is only offered for rotation', async () => {
  const k = kit({ nextLeaf: LAST_LEAF });
  await assert.rejects(next(k, []), LeafExhaustedError);
  await assert.rejects(next(k, [], 0), LeafExhaustedError);
  await assert.rejects(next(k, [], 3), LeafExhaustedError);
  assert.equal(await next(k, [], 2), LAST_LEAF);
  assert.equal(await next(kit({ nextLeaf: 1022 }), [], 0), 1022);
  assert.throws(() => checkSignable(kit({ nextLeaf: LAST_LEAF }), LAST_LEAF, D1, 0), LeafExhaustedError);
  assert.doesNotThrow(() => checkSignable(kit({ nextLeaf: LAST_LEAF }), LAST_LEAF, D1, 2));
  // nothing left at all
  await assert.rejects(next(kit({ nextLeaf: 1024 }), [], 2), LeafExhaustedError);
});

test('markRevealed returns a new kit and leaves the input untouched', () => {
  const k = kit({ nextLeaf: 1, revealed: [0], revealedDigests: { 0: D1 } });
  const k2 = markRevealed(k, 1, D2);
  assert.deepEqual(k2.revealed, [0, 1]);
  assert.equal(k2.revealedDigests[1], D2);
  assert.equal(k2.nextLeaf, 2);
  assert.deepEqual(k.revealed, [0]);
  assert.equal(k.nextLeaf, 1);
  assert.equal(k.revealedDigests[1], undefined);
  // re-marking the same leaf with the same digest does not duplicate it
  assert.deepEqual(markRevealed(k2, 1, D2).revealed, [0, 1]);
  assert.throws(() => markRevealed(k2, 1, D1), LeafReuseError);
});

test('leavesLeft = 1023 - highest used/revealed leaf', () => {
  assert.equal(leavesLeft(kit()), 1024);
  assert.equal(leavesLeft(kit({ nextLeaf: 3, revealed: [0, 1, 2] })), 1021);
  assert.equal(leavesLeft(kit({ nextLeaf: 1, revealed: [0, 7] })), 1016);
  assert.equal(leavesLeft(kit(), 10), 1013); // highest on-chain used leaf
});

test('validateKit accepts a good kit and rejects malformed ones', () => {
  assert.doesNotThrow(() => validateKit(kit(), 31337));
  assert.doesNotThrow(() => validateKit(kit({ seed: '0x' + '07'.repeat(32) }), 31337));
  const bad = [
    [kit(), 84532],
    [kit({ v: 2 }), 31337],
    [kit({ seed: '07'.repeat(31) }), 31337],
    [kit({ seed: 'zz'.repeat(32) }), 31337],
    [kit({ vault: '0x1234' }), 31337],
    [kit({ vault: '0x' + '00'.repeat(20) }), 31337],
    [kit({ nextLeaf: 1025 }), 31337],
    [kit({ nextLeaf: -1 }), 31337],
    [kit({ nextLeaf: 1.5 }), 31337],
    [kit({ revealed: [0, 1024] }), 31337],
    [kit({ revealed: ['1'] }), 31337],
    [kit({ revealed: 'x' }), 31337],
    [kit({ revealedDigests: { 0: 'nope' } }), 31337],
    [null, 31337],
  ];
  for (const [k, id] of bad) assert.throws(() => validateKit(k, id), KitInvalidError, JSON.stringify(k));
});

test('signAction refuses a revealed leaf with another digest and self-verifies', () => {
  const seed = new Uint8Array(32).fill(9);
  const key = deriveKey(seed);
  const k = kit({ seed: '09'.repeat(32) });
  const digest = new Uint8Array(32).fill(0x42);
  const sig = signAction(k, key, 0, digest, 0, { pubSeed: key.pubSeed, root: key.root });
  assert.equal(sig.leaf, 0);
  const k2 = markRevealed(k, 0, '0x' + '42'.repeat(32));
  assert.throws(() => signAction(k2, key, 0, new Uint8Array(32).fill(1), 0, key), LeafReuseError);
  // a different on-chain key (e.g. after rotation) makes self-verification fail
  assert.throws(() => signAction(k, key, 1, digest, 0, { pubSeed: key.pubSeed, root: new Uint8Array(32) }), /self-verification/);
});

// ---------------------------------------------------------------- C1: never below the highest used on-chain leaf

test('gap below the highest used on-chain leaf is never filled (stale kit)', async () => {
  // K2 revealed leaf 5 (tx never landed), K3/K4 landed leaves 6 and 7; the user opens K1 (nextLeaf 5).
  const stale = kit({ nextLeaf: 5, revealed: [0, 1, 2, 3, 4] });
  const used = usedSet(new Set([0, 1, 2, 3, 4, 6, 7]));
  assert.equal(await nextLeaf(stale, used, { highestOnchainUsed: 7 }), 8);
  assert.throws(() => checkSignable(stale, 5, D1, 0, 7), LeafReuseError);
  assert.throws(() => checkSignable(stale, 7, D1, 0, 7), LeafReuseError);
  assert.doesNotThrow(() => checkSignable(stale, 8, D1, 0, 7));
});

test('nextLeaf requires the highest used on-chain leaf', async () => {
  await assert.rejects(nextLeaf(kit(), usedSet(new Set())), TypeError);
  await assert.rejects(nextLeaf(kit(), usedSet(new Set()), { highestOnchainUsed: 1.5 }), TypeError);
});

test('findRetryLeaf only retries a leaf this kit revealed, unused on-chain, above the highest used', async () => {
  const k = kit({ nextLeaf: 6, revealed: [4, 5], revealedDigests: { 4: D1, 5: D2 } });
  // leaf 5 revealed for D2, never landed, nothing landed after it: retry allowed
  assert.equal(await findRetryLeaf(k, D2, usedSet(new Set([4])), 4), 5);
  // a later leaf (6) landed from another kit: leaf 5 is below the highest used, never retried
  assert.equal(await findRetryLeaf(k, D2, usedSet(new Set([4, 6])), 6), null);
  // a leaf the kit did not reveal is never a retry candidate, whatever the digest
  assert.equal(await findRetryLeaf(kit({ nextLeaf: 6 }), D2, usedSet(new Set()), -1), null);
  // missing / bad highestOnchainUsed is refused
  await assert.rejects(findRetryLeaf(k, D2, usedSet(new Set([4]))), TypeError);
});

test('highestUsedLeaf reads the four bitmap words of an epoch', () => {
  assert.equal(highestUsedLeaf([0n, 0n, 0n, 0n]), -1);
  assert.equal(highestUsedLeaf([1n, 0n, 0n, 0n]), 0);
  assert.equal(highestUsedLeaf([(1n << 6n) | (1n << 7n) | 1n, 0n, 0n, 0n]), 7);
  assert.equal(highestUsedLeaf([1n, 1n << 3n, 0n, 0n]), 259);
  assert.equal(highestUsedLeaf([0n, 0n, 0n, 1n << 255n]), 1023);
  assert.throws(() => highestUsedLeaf([0n, 0n, 0n]), TypeError);
});

test('validateKit: scheme field defaults to wots-merkle-h10, unknown schemes are refused', () => {
  assert.doesNotThrow(() => validateKit(kit(), 31337)); // older kits carry no scheme
  assert.doesNotThrow(() => validateKit(kit({ scheme: 'wots-merkle-h10' }), 31337));
  assert.throws(() => validateKit(kit({ scheme: 'sphincs+' }), 31337), KitInvalidError);
  assert.throws(() => validateKit(kit({ scheme: 7 }), 31337), KitInvalidError);
  const f = freshKit(31337, VAULT, new Uint8Array(32).fill(3));
  assert.equal(f.scheme, 'wots-merkle-h10');
  assert.doesNotThrow(() => validateKit(f, 31337));
});

// Audit finding: with leaves 0..1021 used and leaf 1022 signed but not landed, a rotate with leaf 1023 at the same
// nonce dies when 1022 lands first, and the key (and the vault) is locked for good. The last leaf must wait.
test('the last leaf is refused while another signature of the kit has not landed', async () => {
  const k = markRevealed(kit({ nextLeaf: 1022 }), 1022, D1);
  await assert.rejects(async () => {
    const l = await nextLeaf(k, usedSet(new Set()), { highestOnchainUsed: 1021, kind: 2 });
    checkSignable(k, l, D2, 2, 1021);
  }, (e) => e instanceof LeafExhaustedError && /has not landed yet/.test(e.message));
  // once 1022 has landed (highest used = 1022) the rotate may use 1023
  assert.doesNotThrow(() => checkSignable(k, LAST_LEAF, D2, 2, 1022));
  // a re-send of the same digest with the last leaf is still allowed
  const k2 = markRevealed(k, LAST_LEAF, D2);
  assert.doesNotThrow(() => checkSignable(k2, LAST_LEAF, D2, 2, 1022));
  // a revealed leaf below the highest used one is dead, not pending: no block
  const k3 = markRevealed(kit({ nextLeaf: 500 }), 500, D1);
  assert.doesNotThrow(() => checkSignable(k3, LAST_LEAF, D2, 2, 1022));
});
