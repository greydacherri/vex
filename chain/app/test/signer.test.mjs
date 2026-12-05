import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  nextLeaf, markRevealed, checkSignable, findRetryLeaf, leavesLeft, validateKit, signAction,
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

test('signer never reuses a revealed leaf', async () => {
  // revealed [0,1] but the chain only saw leaf 0 used (leaf 1's tx never landed)
  const k = kit({ nextLeaf: 1, revealed: [0, 1], revealedDigests: { 0: D1, 1: D2 } });
  assert.equal(await nextLeaf(k, usedSet(new Set([0]))), 2);
});

test('nextLeaf honours kit.nextLeaf and skips leaves used on-chain', async () => {
  assert.equal(await nextLeaf(kit({ nextLeaf: 5 }), usedSet(new Set())), 5);
  assert.equal(await nextLeaf(kit({ nextLeaf: 5 }), usedSet(new Set([5, 6]))), 7);
  // a kit restored from an old backup: chain knows more than the kit
  assert.equal(await nextLeaf(kit(), usedSet(new Set([0, 1, 2]))), 3);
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
  assert.equal(await findRetryLeaf(k, D2, usedSet(new Set([0]))), 1);
  assert.equal(await findRetryLeaf(k, D2, usedSet(new Set([0, 1]))), null);
  assert.equal(await findRetryLeaf(k, '0x' + '33'.repeat(32), usedSet(new Set())), null);
});

test('leaf 1023 is only offered for rotation', async () => {
  const k = kit({ nextLeaf: LAST_LEAF });
  await assert.rejects(nextLeaf(k, usedSet(new Set())), LeafExhaustedError);
  await assert.rejects(nextLeaf(k, usedSet(new Set()), { kind: 0 }), LeafExhaustedError);
  await assert.rejects(nextLeaf(k, usedSet(new Set()), { kind: 3 }), LeafExhaustedError);
  assert.equal(await nextLeaf(k, usedSet(new Set()), { kind: 2 }), LAST_LEAF);
  assert.equal(await nextLeaf(kit({ nextLeaf: 1022 }), usedSet(new Set()), { kind: 0 }), 1022);
  assert.throws(() => checkSignable(kit({ nextLeaf: LAST_LEAF }), LAST_LEAF, D1, 0), LeafExhaustedError);
  assert.doesNotThrow(() => checkSignable(kit({ nextLeaf: LAST_LEAF }), LAST_LEAF, D1, 2));
  // nothing left at all
  await assert.rejects(nextLeaf(kit({ nextLeaf: 1024 }), usedSet(new Set()), { kind: 2 }), LeafExhaustedError);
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
