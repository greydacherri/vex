import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { computeVaultAddress, vaultSalt } from '../lib/create2.js';
import { KEYCOVE_CREATION_CODE, KEYCOVE_CREATION_CODE_HASH } from '../lib/create2-params.js';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { bytesToHex, hexToBytes } from '../lib/signer.js';

// Exported by forge: test_exportCreate2Vector in chain/test/Keycove.t.sol.
const V = JSON.parse(readFileSync(new URL('../../test/vectors/create2.json', import.meta.url), 'utf8'));

test('pinned Keycove creation code equals the forge export', () => {
  assert.equal(KEYCOVE_CREATION_CODE.toLowerCase(), V.creationCode.toLowerCase());
  assert.equal(KEYCOVE_CREATION_CODE_HASH.toLowerCase(), V.creationCodeHash.toLowerCase());
  assert.equal(bytesToHex(keccak_256(hexToBytes(KEYCOVE_CREATION_CODE))), KEYCOVE_CREATION_CODE_HASH);
});

test('local CREATE2 address equals the factory predict() from forge', () => {
  const got = computeVaultAddress({
    chainId: V.chainId, factory: V.factory, verifier: V.verifier, pubSeed: V.pubSeed, root: V.root,
  });
  assert.equal(got, V.vault.toLowerCase());
});

test('salt and address depend on the chain id', () => {
  const base = { factory: V.factory, verifier: V.verifier, pubSeed: V.pubSeed, root: V.root };
  assert.notEqual(vaultSalt(46630, V.pubSeed, V.root), vaultSalt(84532, V.pubSeed, V.root));
  assert.notEqual(computeVaultAddress({ ...base, chainId: 46630 }), computeVaultAddress({ ...base, chainId: 84532 }));
});

test('computeVaultAddress rejects malformed input', () => {
  const ok = { chainId: V.chainId, factory: V.factory, verifier: V.verifier, pubSeed: V.pubSeed, root: V.root };
  assert.throws(() => computeVaultAddress({ ...ok, factory: null }));
  assert.throws(() => computeVaultAddress({ ...ok, verifier: '0x1234' }));
  assert.throws(() => computeVaultAddress({ ...ok, chainId: 0 }));
});
