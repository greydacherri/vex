import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { QVAULT_V2_CREATION_CODE, QVAULT_V2_CREATION_CODE_HASH } from '../lib/create2-v2-params.js';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { bytesToHex, hexToBytes } from '../lib/signer.js';

// Exported by forge: test_exportCreate2VectorV2 in chain/test/QVaultFactoryV2.t.sol.
const V = JSON.parse(readFileSync(new URL('../../test/vectors/create2-v2.json', import.meta.url), 'utf8'));

const pad32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');

test('pinned QVaultV2 creation code equals the forge export', () => {
  assert.equal(QVAULT_V2_CREATION_CODE.toLowerCase(), V.creationCode.toLowerCase());
  assert.equal(QVAULT_V2_CREATION_CODE_HASH.toLowerCase(), V.creationCodeHash.toLowerCase());
  assert.equal(bytesToHex(keccak_256(hexToBytes(QVAULT_V2_CREATION_CODE))), QVAULT_V2_CREATION_CODE_HASH);
});

test('init code hash and CREATE2 address recomputed from the pinned code equal the forge export', () => {
  const args = [V.mlDsaVerifier, V.recoveryVerifier, V.mainKeyHash, V.recPubSeed, V.recRoot, ...V.guardians].map(pad32).join('');
  const initHash = bytesToHex(keccak_256(hexToBytes(QVAULT_V2_CREATION_CODE + args)));
  assert.equal(initHash, V.initCodeHash.toLowerCase());
  const salt = bytesToHex(keccak_256(hexToBytes(
    [BigInt(V.chainId).toString(16), V.mainKeyHash, V.recPubSeed, V.recRoot, ...V.guardians].map(pad32).join(''))));
  const addr = bytesToHex(keccak_256(hexToBytes(`ff${pad32(V.factory).slice(24)}${salt.slice(2)}${initHash.slice(2)}`))).slice(-40);
  assert.equal(`0x${addr}`, V.vault.toLowerCase());
});
