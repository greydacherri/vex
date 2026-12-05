import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { PK_BYTES, SIG_BYTES, keygen, sign, verify, keyHash } from '../lib/mldsa.js';

const vec = (n) => JSON.parse(readFileSync(new URL(`../../test/vectors/${n}`, import.meta.url), 'utf8'));
const fromHex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const toHex = (b) => '0x' + Buffer.from(b).toString('hex');

const seed = new Uint8Array(32).fill(7);
const digest = keccak_256(new TextEncoder().encode('digest'));
let kp, sig;
const getKp = () => (kp ??= keygen(seed));
const getSig = () => (sig ??= sign(getKp().sk, digest));

test('constants', () => {
  assert.deepEqual([PK_BYTES, SIG_BYTES], [1952, 3309]);
});

test('keygen is deterministic and pk has 1952 bytes', () => {
  const again = keygen(seed);
  assert.equal(getKp().pk.length, PK_BYTES);
  assert.deepEqual(again.pk, getKp().pk);
  assert.notDeepEqual(keygen(new Uint8Array(32).fill(8)).pk, getKp().pk);
});

test('sign then verify; signature has 3309 bytes; signing is deterministic', () => {
  assert.equal(getSig().length, SIG_BYTES);
  assert.equal(verify(getKp().pk, digest, getSig()), true);
  assert.deepEqual(sign(getKp().sk, digest), getSig());
});

test('tampering fails verify', () => {
  const bad = getSig().slice();
  bad[100] ^= 1;
  assert.equal(verify(getKp().pk, digest, bad), false);
  const d2 = digest.slice();
  d2[0] ^= 1;
  assert.equal(verify(getKp().pk, d2, getSig()), false);
  assert.equal(verify(getKp().pk, digest, getSig().slice(0, SIG_BYTES - 1)), false);
});

test('input validation', () => {
  assert.throws(() => keygen(new Uint8Array(31)));
  assert.throws(() => sign(getKp().sk, new Uint8Array(31)));
  assert.equal(verify(getKp().pk, new Uint8Array(31), getSig()), false);
  assert.equal(verify(getKp().pk.slice(1), digest, getSig()), false);
});

test('keyHash is keccak256 of pk', () => {
  assert.equal(keyHash(getKp().pk), toHex(keccak_256(getKp().pk)));
});

test('NIST ACVP keyGen vectors (ML-DSA-65): seed -> pk', () => {
  const v = vec('mldsa65-keygen-acvp.json');
  assert.ok(v.tests.length >= 1);
  for (const t of v.tests) assert.equal(toHex(keygen(fromHex(t.seed)).pk), t.pk, `tcId ${t.tcId}`);
});

test('OpenSSL digest vectors: every case verifies as expected; seeds give the same pk', () => {
  const v = vec('mldsa65-digest.json');
  assert.equal(v.pk.length, 18);
  for (let i = 0; i < v.pk.length; i++) {
    assert.equal(verify(fromHex(v.pk[i]), fromHex(v.digest[i]), fromHex(v.sig[i])), v.passed[i], v.reason[i]);
  }
  // seeds = keccak256("QVAULT-MLDSA-SEED-<i>"); case 0 uses seed 1, cases 2 and 4 use seeds 2 and 3
  const pkOf = (i) => toHex(keygen(keccak_256(new TextEncoder().encode(`QVAULT-MLDSA-SEED-${i}`))).pk);
  assert.equal(pkOf(1), v.pk[0]);
  assert.equal(pkOf(2), v.pk[2]);
  assert.equal(pkOf(3), v.pk[4]);
});

test('JS vectors file is reproducible from the generator', () => {
  const v = vec('mldsa65.json');
  assert.equal(v.cases.length, 3);
  assert.equal(v.pk, toHex(keygen(fromHex(v.seed)).pk));
  assert.equal(v.pkHash, keyHash(fromHex(v.pk)));
  for (const c of v.cases) {
    assert.equal(verify(fromHex(v.pk), fromHex(c.digest), fromHex(c.sig)), true);
    assert.equal(toHex(sign(keygen(fromHex(v.seed)).sk, fromHex(c.digest))), c.sig);
  }
});
