import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  formatDuration, recoveryStatus, chainNow, detectVaultVersion, PROBE_SELECTORS, parseGuardianSet, NO_GUARDIANS,
  guardiansEnabled, guardianIndex, approvalSummary, parseKeyHash, v2KitFilename, isOlderRecoveryCopy, sourceLabel, shortHash,
} from '../lib/v2view.js';
import { freshMainKit, freshRecoveryKit, markRevealed } from '../lib/signer.js';

const A = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const B = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';
const C = '0x90F79bf6EB2c4f870365E785982E1f101E93b906';
const VAULT = '0x' + '11'.repeat(20);

test('formatDuration', () => {
  assert.equal(formatDuration(48 * 3600), '2 d 0 h');
  assert.equal(formatDuration(47 * 3600 + 59 * 60), '1 d 23 h');
  assert.equal(formatDuration(3 * 3600 + 5 * 60 + 9), '3 h 5 min');
  assert.equal(formatDuration(12 * 60 + 59), '12 min');
  assert.equal(formatDuration(59), 'under 1 min');
  assert.equal(formatDuration(-5), 'under 1 min');
});

test('recoveryStatus: nothing pending, counting down, finalizable from eta on', () => {
  assert.deepEqual(recoveryStatus({ eta: 0n }, 1000), { pending: false });
  assert.deepEqual(recoveryStatus(null, 1000), { pending: false });
  const eta = 1_000_000n;
  const before = recoveryStatus({ eta }, 1_000_000 - 3600);
  assert.equal(before.ready, false);
  assert.equal(before.secondsLeft, 3600);
  assert.match(before.text, /^1 h 0 min left/);
  const at = recoveryStatus({ eta }, 1_000_000);
  assert.equal(at.ready, true, 'finalize allowed exactly at eta');
  assert.match(at.text, /can be finalized now/);
  assert.equal(recoveryStatus({ eta }, 1_000_001).ready, true);
  assert.equal(recoveryStatus({ eta }, 999_999).ready, false);
});

test('chainNow adds elapsed wall time to the block timestamp, never less', () => {
  assert.equal(chainNow(100, 5000, 7500), 102);
  assert.equal(chainNow(100, 5000, 4000), 100);
});

test('detectVaultVersion: no code, V2, stage-1, unknown', async () => {
  const deps = (code, answers) => ({
    hasCode: async () => code,
    call: async (_a, sel) => { if (answers[sel]) return '0x' + '00'.repeat(31) + '01'; throw new Error('revert'); },
  });
  assert.equal(await detectVaultVersion(VAULT, deps(false, {})), 0);
  assert.equal(await detectVaultVersion(VAULT, deps(true, { [PROBE_SELECTORS.mainKeyHash]: 1 })), 2);
  assert.equal(await detectVaultVersion(VAULT, deps(true, { [PROBE_SELECTORS.pubSeed]: 1 })), 1);
  await assert.rejects(detectVaultVersion(VAULT, deps(true, {})), /not a Keycove vault/);
  assert.equal(PROBE_SELECTORS.mainKeyHash.length, 10);
  assert.notEqual(PROBE_SELECTORS.mainKeyHash, PROBE_SELECTORS.pubSeed);
});

test('parseGuardianSet: three distinct non-zero addresses, or disabled', () => {
  assert.deepEqual(parseGuardianSet([A, B, C]), [A, B, C]);
  assert.deepEqual(parseGuardianSet([A.toLowerCase(), B, C])[0], A);
  assert.deepEqual(parseGuardianSet(['', '', ''], { disable: true }), [...NO_GUARDIANS]);
  assert.throws(() => parseGuardianSet([A, A.toLowerCase(), C]), /different/);
  assert.throws(() => parseGuardianSet([A, B]), /exactly three/);
  assert.throws(() => parseGuardianSet([A, B, NO_GUARDIANS[0]]), /zero address/);
  assert.throws(() => parseGuardianSet([A, B, 'nope']), /Guardian 3/);
  assert.throws(() => parseGuardianSet([A, B, VAULT], { vault: VAULT }), /vault itself/);
  assert.equal(guardiansEnabled(NO_GUARDIANS), false);
  assert.equal(guardiansEnabled([A, B, C]), true);
});

test('guardianIndex and approvalSummary', () => {
  assert.equal(guardianIndex([A, B, C].map((x) => x.toLowerCase()), C), 2);
  assert.equal(guardianIndex(NO_GUARDIANS, NO_GUARDIANS[0]), -1);
  assert.equal(guardianIndex([A, B, C], VAULT), -1);
  assert.deepEqual(approvalSummary(0n), { approved: [false, false, false], count: 0, needed: 2 });
  assert.deepEqual(approvalSummary(5n), { approved: [true, false, true], count: 2, needed: 2 });
});

test('parseKeyHash, sourceLabel, shortHash', () => {
  const hsh = '0x' + 'aB'.repeat(32);
  assert.equal(parseKeyHash(hsh), hsh.toLowerCase());
  assert.throws(() => parseKeyHash('0x' + '00'.repeat(32)), /zero/);
  assert.throws(() => parseKeyHash('0x1234'), /64 hex/);
  assert.equal(sourceLabel(1), 'the recovery key');
  assert.equal(sourceLabel(2), 'two guardians');
  assert.equal(shortHash(hsh.toLowerCase()), '0xabababab…abababab');
});

test('v2KitFilename carries role, chain, vault, key id and (recovery) the next leaf', () => {
  const seed = new Uint8Array(32).fill(7);
  const m = freshMainKit(31337, VAULT, seed);
  const r = freshRecoveryKit(31337, VAULT, seed);
  assert.equal(v2KitFilename(m, '0xdeadbeef00'), 'keycove-v2-main-31337-11111111-keydeadbeef.txt');
  assert.equal(v2KitFilename(r, '0xcafebabe00'), 'keycove-v2-recovery-31337-11111111-keycafebabe-leaf0.txt');
  assert.equal(v2KitFilename(markRevealed(r, 3, '0x' + '22'.repeat(32)), '0xcafebabe'), 'keycove-v2-recovery-31337-11111111-keycafebabe-leaf4.txt');
  assert.throws(() => v2KitFilename({ ...m, role: undefined }, '0x00'), TypeError);
});

test('isOlderRecoveryCopy flags a kit missing a leaf this page already saw revealed', () => {
  const r = freshRecoveryKit(31337, VAULT, new Uint8Array(32).fill(1));
  const r1 = markRevealed(r, 0, '0x' + '22'.repeat(32));
  assert.equal(isOlderRecoveryCopy(r, undefined), false);
  assert.equal(isOlderRecoveryCopy(r, [0]), true);
  assert.equal(isOlderRecoveryCopy(r1, [0]), false);
});

test('mainKeyReplaced: warns once the on-chain main key differs from the session key', async () => {
  const { mainKeyReplaced, KEY_REPLACED } = await import('../lib/v2view.js');
  const a = '0x' + 'ab'.repeat(32);
  const b = '0x' + 'cd'.repeat(32);
  assert.equal(mainKeyReplaced(a, a.toUpperCase().replace('0X', '0x')), null);
  assert.equal(mainKeyReplaced(a, b), KEY_REPLACED);
  assert.match(KEY_REPLACED, /no longer controls it/);
  assert.equal(mainKeyReplaced(a, undefined), null);
});
