import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { encodeExecute, encodeParams, encodeCreate, actionDigest } from '../lib/abi.js';

const V = JSON.parse(readFileSync(new URL('../../test/vectors/digest.json', import.meta.url), 'utf8'));
const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(h.slice(2), 'hex'));
const A = (c) => '0x' + c.repeat(40);

const fields = [
  { to: '0x00000000000000000000000000000000000A11CE', amount: 10n ** 18n },
  { token: A('3'), to: '0x00000000000000000000000000000000000A11CE', amount: 12345n },
  { newPubSeed: hex(unhex(V.kind2.params).slice(0, 32)), newRoot: hex(unhex(V.kind2.params).slice(32, 64)) },
  { newVault: A('4'), tokens: [A('1'), A('2')] },
];

const sig = {
  leaf: 5,
  chains: Array.from({ length: 67 }, (_, i) => { const b = new Uint8Array(32); b[31] = i + 1; return b; }),
  path: Array.from({ length: 10 }, (_, j) => { const b = new Uint8Array(32); b[31] = 100 + j; return b; }),
};

for (let k = 0; k < 4; k++) {
  const v = V['kind' + k];
  test(`kind ${k}: params, digest and calldata match forge`, () => {
    const params = encodeParams(k, fields[k]);
    assert.equal(hex(params), v.params);
    const d = actionDigest({ chainId: BigInt(V.chainId), vault: V.vault, nonce: BigInt(V.nonce), kind: k, params });
    assert.equal(hex(d), v.digest);
    assert.equal(encodeExecute(k, params, sig), v.calldata);
  });
}

test('encodeCreate has selector and two words', () => {
  const out = encodeCreate('0x' + '11'.repeat(32), '0x' + '22'.repeat(32));
  assert.equal(out.length, 2 + 8 + 128);
  assert.ok(out.endsWith('11'.repeat(32) + '22'.repeat(32)));
});

test('wrong shapes throw TypeError', () => {
  assert.throws(() => encodeParams(0, { to: '0x12', amount: 1n }), TypeError);
  assert.throws(() => encodeParams(0, { to: A('1'), amount: 1 }), TypeError);
  assert.throws(() => encodeParams(0, { to: A('1') }), TypeError);
  assert.throws(() => encodeParams(3, { newVault: A('1'), tokens: 'x' }), TypeError);
  assert.throws(() => encodeParams(2, { newPubSeed: '0x00', newRoot: '0x00' }), TypeError);
  assert.throws(() => encodeParams(9, {}), TypeError);
  assert.throws(() => encodeExecute(0, new Uint8Array(0), { ...sig, path: sig.path.slice(1) }), TypeError);
});
