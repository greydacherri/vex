import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  validateKit, freshKit, freshMainKit, freshRecoveryKit, nextLeaf, checkSignable, markRevealed,
  KitInvalidError, LeafReuseError, LeafExhaustedError, RECOVERY_PROPOSE, LAST_LEAF,
} from '../lib/signer.js';

const VAULT = '0x' + 'ab'.repeat(20);
const SEED = new Uint8Array(32).fill(7);
const D1 = '0x' + '11'.repeat(32);
const D2 = '0x' + '22'.repeat(32);

const stage1 = () => freshKit(31337, VAULT, SEED);
const main = () => freshMainKit(31337, VAULT, SEED);
const recovery = () => freshRecoveryKit(31337, VAULT, SEED);

const V1 = { chainId: 31337, version: 1 };
const MAIN = { chainId: 31337, version: 2, role: 'main' };
const REC = { chainId: 31337, version: 2, role: 'recovery' };

test('fresh kits have the documented shapes', () => {
  assert.deepEqual(Object.keys(main()).sort(), ['chainId', 'role', 'scheme', 'seed', 'v', 'vault']);
  assert.equal(main().v, 2);
  assert.equal(main().scheme, 'mldsa65');
  assert.equal(main().role, 'main');
  const r = recovery();
  assert.equal(r.v, 2);
  assert.equal(r.scheme, 'wots-merkle-h10');
  assert.equal(r.role, 'recovery');
  assert.deepEqual([r.nextLeaf, r.revealed, r.revealedDigests], [0, [], {}]);
});

test('each kit is accepted only in its own screen', () => {
  assert.doesNotThrow(() => validateKit(stage1(), V1));
  assert.doesNotThrow(() => validateKit(main(), MAIN));
  assert.doesNotThrow(() => validateKit(recovery(), REC));
  // legacy call form: a bare chain id means a stage-1 screen
  assert.doesNotThrow(() => validateKit(stage1(), 31337));
  assert.throws(() => validateKit(main(), 31337), KitInvalidError);
});

test('role/version confusion is refused with a message naming expected and found', () => {
  const cases = [
    [stage1(), MAIN, /V2 main-key kit.*stage-1/],
    [stage1(), REC, /V2 recovery-key kit.*stage-1/],
    [main(), V1, /stage-1 .*V2 main-key kit/],
    [main(), REC, /V2 recovery-key kit.*V2 main-key kit/],
    [recovery(), V1, /stage-1 .*V2 recovery-key kit/],
    [recovery(), MAIN, /V2 main-key kit.*V2 recovery-key kit/],
    // a stage-1 kit without a scheme field is still a stage-1 kit
    [(() => { const k = stage1(); delete k.scheme; return k; })(), MAIN, /V2 main-key kit.*stage-1/],
  ];
  for (const [k, opts, re] of cases) {
    assert.throws(() => validateKit(k, opts), (e) => e instanceof KitInvalidError && re.test(e.message), `${k.role || 'stage-1'} in ${opts.role || 'v1'}`);
  }
});

test('scheme must match the role', () => {
  assert.throws(() => validateKit({ ...main(), scheme: 'wots-merkle-h10' }, MAIN), /mldsa65.*wots-merkle-h10/);
  assert.throws(() => validateKit({ ...recovery(), scheme: 'mldsa65' }, REC), /wots-merkle-h10.*mldsa65/);
  assert.throws(() => validateKit({ ...recovery(), scheme: undefined }, REC), KitInvalidError); // required for V2
  assert.throws(() => validateKit({ ...stage1(), scheme: 'mldsa65' }, V1), KitInvalidError);
  // a kit claiming a role with v 1 (or no role with v 2) is not a known kit
  assert.throws(() => validateKit({ ...stage1(), role: 'main' }, V1), /unknown kit/);
  assert.throws(() => validateKit({ ...main(), role: undefined }, MAIN), /unknown kit/);
  assert.throws(() => validateKit({ ...main(), role: 'guardian' }, MAIN), /unknown kit/);
});

test('V2 kits get the same field checks as stage 1', () => {
  assert.throws(() => validateKit(main(), { ...MAIN, chainId: 84532 }), /chain 31337.*84532/);
  assert.throws(() => validateKit({ ...main(), seed: 'zz' }, MAIN), KitInvalidError);
  assert.throws(() => validateKit({ ...main(), vault: '0x' + '00'.repeat(20) }, MAIN), KitInvalidError);
  assert.throws(() => validateKit({ ...main(), revealed: [0] }, MAIN), /main-key kit has no leaves/);
  assert.throws(() => validateKit({ ...recovery(), revealed: [1024] }, REC), KitInvalidError);
  assert.throws(() => validateKit({ ...recovery(), revealedDigests: { 3: D1 } }, REC), /stray leaf 3/);
});

test('bad options are a programming error, not a kit error', () => {
  assert.throws(() => validateKit(main(), { chainId: 31337, version: 2 }), TypeError); // role required for V2
  assert.throws(() => validateKit(stage1(), { chainId: 31337, version: 1, role: 'main' }), TypeError);
  assert.throws(() => validateKit(stage1(), { chainId: 31337, version: 3 }), TypeError);
});

// Recovery leaves follow the stage-1 rules, except that no leaf is reserved: leaf 1023 may propose.
const used = (s) => async (l) => s.has(l);
test('recovery leaf selection: above the highest used recovery leaf and the kit record; 1023 allowed', async () => {
  const r = recovery();
  assert.equal(await nextLeaf(r, used(new Set([0, 5])), { kind: RECOVERY_PROPOSE, highestOnchainUsed: 5 }), 6);
  const k = { ...r, nextLeaf: 1023 };
  assert.equal(await nextLeaf(k, used(new Set()), { kind: RECOVERY_PROPOSE, highestOnchainUsed: -1 }), LAST_LEAF);
  assert.doesNotThrow(() => checkSignable(k, LAST_LEAF, D1, RECOVERY_PROPOSE, -1));
  await assert.rejects(nextLeaf({ ...r, nextLeaf: 1024 }, used(new Set()), { kind: RECOVERY_PROPOSE, highestOnchainUsed: -1 }), LeafExhaustedError);
});

test('a burned recovery leaf never signs a different digest', () => {
  const k = markRevealed(recovery(), 0, D1);
  assert.throws(() => checkSignable(k, 0, D2, RECOVERY_PROPOSE, -1), LeafReuseError);
  assert.doesNotThrow(() => checkSignable(k, 0, D1, RECOVERY_PROPOSE, -1)); // same digest: a re-send
  assert.throws(() => checkSignable(k, 0, D1, RECOVERY_PROPOSE, 0), LeafReuseError); // used on-chain
});
