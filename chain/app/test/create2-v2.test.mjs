import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KEYCOVE_V2_CREATION_CODE, KEYCOVE_V2_CREATION_CODE_HASH } from '../lib/create2-v2-params.js';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { bytesToHex, hexToBytes } from '../lib/signer.js';

// Exported by forge: test_exportCreate2VectorV2 in chain/test/KeycoveFactoryV2.t.sol.
const V = JSON.parse(readFileSync(new URL('../../test/vectors/create2-v2.json', import.meta.url), 'utf8'));

const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');

test('pinned KeycoveV2 creation code equals the forge export', () => {
  assert.equal(KEYCOVE_V2_CREATION_CODE.toLowerCase(), V.creationCode.toLowerCase());
  assert.equal(KEYCOVE_V2_CREATION_CODE_HASH.toLowerCase(), V.creationCodeHash.toLowerCase());
  assert.equal(bytesToHex(keccak_256(hexToBytes(KEYCOVE_V2_CREATION_CODE))), KEYCOVE_V2_CREATION_CODE_HASH);
});

test('init code hash and CREATE2 address recomputed from the pinned code equal the forge export', () => {
  const args = [V.mlDsaVerifier, V.recoveryVerifier, V.mainKeyHash, V.recPubSeed, V.recRoot, ...V.guardians].map(pad32).join('');
  const initHash = bytesToHex(keccak_256(hexToBytes(KEYCOVE_V2_CREATION_CODE + args)));
  assert.equal(initHash, V.initCodeHash.toLowerCase());
  const salt = bytesToHex(keccak_256(hexToBytes(
    [BigInt(V.chainId).toString(16), V.mainKeyHash, V.recPubSeed, V.recRoot, ...V.guardians].map(pad32).join(''))));
  const addr = bytesToHex(keccak_256(hexToBytes(`ff${pad32(V.factory).slice(24)}${salt.slice(2)}${initHash.slice(2)}`))).slice(-40);
  assert.equal(`0x${addr}`, V.vault.toLowerCase());
});

test('computeVaultAddressV2 (app library) equals the forge export; every argument moves the address', async () => {
  const { computeVaultAddressV2 } = await import('../lib/create2.js');
  const args = {
    chainId: V.chainId, factoryV2: V.factory, mlDsaVerifier: V.mlDsaVerifier, recoveryVerifier: V.recoveryVerifier,
    mainKeyHash: V.mainKeyHash, recPubSeed: V.recPubSeed, recRoot: V.recRoot, guardians: V.guardians,
  };
  const a = computeVaultAddressV2(args);
  assert.equal(a, V.vault.toLowerCase());
  const other = '0x' + '77'.repeat(32);
  for (const over of [{ chainId: 1 }, { mlDsaVerifier: V.recoveryVerifier }, { recoveryVerifier: V.mlDsaVerifier }, { mainKeyHash: other },
    { recPubSeed: other }, { recRoot: other }, { guardians: [V.guardians[1], V.guardians[0], V.guardians[2]] }]) {
    assert.notEqual(computeVaultAddressV2({ ...args, ...over }), a, Object.keys(over)[0]);
  }
  assert.throws(() => computeVaultAddressV2({ ...args, guardians: V.guardians.slice(0, 2) }), TypeError);
});
