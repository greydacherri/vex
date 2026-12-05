import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  KIND_V2, encodeParamsV2, encodeExecuteV2, actionDigestV2, recoveryDigest, encodeProposeRecovery,
  encodeApproveRecovery, encodeFinalizeRecovery, encodeRegister, encodeCreateV2,
} from '../lib/abi.js';

// Exported by forge: test_exportDigestVectorV2 in chain/test/KeycoveFactoryV2.t.sol (canonical KeycoveV2 artifact).
const V = JSON.parse(readFileSync(new URL('../../test/vectors/digest-v2.json', import.meta.url), 'utf8'));
const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(h.slice(2), 'hex'));
const A = (c) => '0x' + c.repeat(40);
const ALICE = '0x00000000000000000000000000000000000A11CE';
const G = ['0x0000000000000000000000000000000000006001', '0x0000000000000000000000000000000000006002', '0x0000000000000000000000000000000000006004'];
const k4 = unhex(V.kind4.params);

const fields = [
  { to: ALICE, amount: 10n ** 18n },
  { token: A('3'), to: ALICE, amount: 12345n },
  { newMainKeyHash: V.newMainKeyHash },
  { newVault: A('4'), tokens: [A('1'), A('2')] },
  { pubSeed: hex(k4.slice(0, 32)), root: hex(k4.slice(32, 64)) },
  { guardians: G },
  {},
];

const pk = unhex(V.pk);
const sig = unhex(V.sig);
const wotsSig = {
  leaf: 1023,
  chains: Array.from({ length: 67 }, (_, i) => { const b = new Uint8Array(32); b[31] = i + 1; return b; }),
  path: Array.from({ length: 10 }, (_, j) => { const b = new Uint8Array(32); b[31] = 100 + j; return b; }),
};

test('kind constants follow the contract', () => {
  assert.deepEqual(KIND_V2, { TransferETH: 0, TransferERC20: 1, RotateMain: 2, Migrate: 3, SetRecovery: 4, SetGuardians: 5, CancelRecovery: 6 });
});

for (let k = 0; k < 7; k++) {
  const v = V['kind' + k];
  test(`V2 kind ${k}: params, digest and execute calldata equal the forge export`, () => {
    const params = encodeParamsV2(k, fields[k]);
    assert.equal(hex(params), v.params);
    const d = actionDigestV2({ chainId: V.chainId, vault: V.vault, nonce: BigInt(V.nonce), kind: k, params });
    assert.equal(hex(d), v.digest);
    assert.equal(encodeExecuteV2(k, params, pk, sig), v.calldata);
  });
}

test('recovery digest and propose/approve/finalize calldata equal the forge export', () => {
  const d = recoveryDigest({ chainId: V.chainId, vault: V.vault, recoveryNonce: BigInt(V.recoveryNonce), newMainKeyHash: V.newMainKeyHash });
  assert.equal(hex(d), V.recoveryDigest);
  assert.equal(encodeProposeRecovery(V.newMainKeyHash, wotsSig), V.proposeCalldata);
  assert.equal(encodeApproveRecovery(V.newMainKeyHash), V.approveCalldata);
  assert.equal(encodeFinalizeRecovery(), V.finalizeCalldata);
});

test('register and createV2 calldata equal the forge export', () => {
  assert.equal(encodeRegister(pk), V.registerCalldata);
  assert.equal(encodeCreateV2({ mainKeyHash: V.mainKeyHash, recPubSeed: V.recPubSeed, recRoot: V.recRoot, guardians: V.guardians }), V.createCalldata);
});

test('digests bind chain id, vault, nonce and kind', () => {
  const params = encodeParamsV2(0, fields[0]);
  const base = { chainId: V.chainId, vault: V.vault, nonce: BigInt(V.nonce), kind: 0, params };
  const d0 = hex(actionDigestV2(base));
  for (const over of [{ chainId: 1 }, { vault: A('9') }, { nonce: 8n }, { kind: 1 }]) {
    assert.notEqual(hex(actionDigestV2({ ...base, ...over })), d0, JSON.stringify(over, (_, x) => (typeof x === 'bigint' ? String(x) : x)));
  }
  const r = { chainId: V.chainId, vault: V.vault, recoveryNonce: 3n, newMainKeyHash: V.newMainKeyHash };
  assert.notEqual(hex(recoveryDigest({ ...r, recoveryNonce: 4n })), V.recoveryDigest);
  assert.notEqual(hex(recoveryDigest({ ...r, chainId: 1 })), V.recoveryDigest);
});

test('wrong shapes throw TypeError', () => {
  assert.throws(() => encodeParamsV2(0, { to: '0x12', amount: 1n }), TypeError);
  assert.throws(() => encodeParamsV2(2, { newMainKeyHash: '0x00' }), TypeError);
  assert.throws(() => encodeParamsV2(5, { guardians: G.slice(0, 2) }), TypeError);
  assert.throws(() => encodeParamsV2(6, { anything: 1 }), TypeError); // CancelRecovery has no fields
  assert.throws(() => encodeParamsV2(7, {}), TypeError);
  assert.throws(() => encodeExecuteV2(0, new Uint8Array(0), pk.slice(1), sig), TypeError); // pk must be 1952 bytes
  assert.throws(() => encodeExecuteV2(0, new Uint8Array(0), pk, sig.slice(1)), TypeError); // sig must be 3309 bytes
  assert.throws(() => encodeRegister(pk.slice(1)), TypeError);
  assert.throws(() => encodeCreateV2({ mainKeyHash: V.mainKeyHash, recPubSeed: V.recPubSeed, recRoot: V.recRoot, guardians: [] }), TypeError);
  assert.throws(() => encodeProposeRecovery(V.newMainKeyHash, { ...wotsSig, path: [] }), TypeError);
});
