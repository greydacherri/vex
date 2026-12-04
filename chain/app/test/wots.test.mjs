import { test } from 'node:test';
import assert from 'node:assert/strict';
import { digits, deriveKey, sign, verify, LEN, H, LEAVES } from '../lib/wots.js';

const seed = new Uint8Array(32).fill(1);
let key;
let deriveMs;
const getKey = () => {
  if (!key) {
    const t = Date.now();
    key = deriveKey(seed);
    deriveMs = Date.now() - t;
  }
  return key;
};
const clone = (sig) => ({ leaf: sig.leaf, chains: sig.chains.map((c) => c.slice()), path: sig.path.map((p) => p.slice()) });

test('constants', () => {
  assert.deepEqual([LEN, H, LEAVES], [67, 10, 1024]);
});

test('digits of zeros', () => {
  const d = digits(new Uint8Array(32));
  assert.equal(d.length, 67);
  assert.ok(d.slice(0, 64).every((x) => x === 0));
  assert.deepEqual(d.slice(64), [3, 12, 0]);
});

test('digits of 0xff', () => {
  const d = digits(new Uint8Array(32).fill(0xff));
  assert.ok(d.slice(0, 64).every((x) => x === 15));
  assert.deepEqual(d.slice(64), [0, 0, 0]);
});

test('deriveKey is deterministic and seed-dependent; reports time', () => {
  const k = getKey();
  console.log(`deriveKey took ${deriveMs} ms`);
  assert.ok(deriveMs < 20000);
  assert.equal(k.leafPks.length, 1024);
  const progress = [];
  const k2 = deriveKey(seed, (done, total) => progress.push([done, total]));
  assert.deepEqual(k2.root, k.root);
  assert.deepEqual(progress[progress.length - 1], [1024, 1024]);
  const k3 = deriveKey(new Uint8Array(32).fill(2));
  assert.notDeepEqual(k3.root, k.root);
});

const digest = Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 0xff);

test('sign/verify for leaves 0, 511, 1023', () => {
  const k = getKey();
  for (const leaf of [0, 511, 1023]) {
    const sig = sign(seed, k.pubSeed, k.leafPks, leaf, digest);
    assert.equal(sig.chains.length, 67);
    assert.equal(sig.path.length, 10);
    assert.equal(verify(k.pubSeed, k.root, digest, sig), true);
  }
});

test('verify rejects tampering', () => {
  const k = getKey();
  const sig = sign(seed, k.pubSeed, k.leafPks, 7, digest);
  assert.equal(verify(k.pubSeed, k.root, digest, sig), true);
  const bad = new Uint8Array(digest); bad[5] ^= 1;
  assert.equal(verify(k.pubSeed, k.root, bad, sig), false);
  const s1 = clone(sig); s1.chains[30][0] ^= 1;
  assert.equal(verify(k.pubSeed, k.root, digest, s1), false);
  const s2 = clone(sig); s2.path[4][31] ^= 1;
  assert.equal(verify(k.pubSeed, k.root, digest, s2), false);
  const s3 = clone(sig); s3.leaf = 6;
  assert.equal(verify(k.pubSeed, k.root, digest, s3), false);
});
