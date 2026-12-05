import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SigningLock, SigningBusyError, StaleSessionError } from '../lib/signlock.js';
import { kitFilename } from '../lib/vault.js';

test('a second acquire is refused while the first is held', () => {
  const lock = new SigningLock();
  const sess = {};
  const t1 = lock.acquire(sess);
  assert.throws(() => lock.acquire(sess), SigningBusyError);
  assert.throws(() => lock.acquire({}), SigningBusyError);
  lock.release(t1);
  const t2 = lock.acquire(sess);
  assert.ok(t2);
  lock.release(t1); // stale release does not free someone else's hold
  assert.throws(() => lock.acquire(sess), SigningBusyError);
  lock.release(t2);
  assert.ok(lock.acquire(sess));
});

test('commit is refused for a stale session or a lost lock', () => {
  const lock = new SigningLock();
  const s1 = {};
  const t = lock.acquire(s1);
  assert.doesNotThrow(() => lock.check(t, s1));
  assert.throws(() => lock.check(t, {}), StaleSessionError); // vault replaced (open / rotate / migrate)
  assert.throws(() => lock.check(t, null), StaleSessionError); // vault closed
  lock.release(t);
  assert.throws(() => lock.check(t, s1), SigningBusyError);
});

test('kit file names identify the key, not just the vault', () => {
  const kit = { chainId: 31337, vault: '0x' + 'ab'.repeat(20), nextLeaf: 3 };
  const k1 = { pubSeed: new Uint8Array(32).fill(1), root: new Uint8Array(32).fill(2) };
  const k2 = { pubSeed: new Uint8Array(32).fill(3), root: new Uint8Array(32).fill(4) };
  const n1 = kitFilename(kit, k1);
  const n2 = kitFilename(kit, k2);
  assert.notEqual(n1, n2);
  assert.match(n1, /^keycove-kit-31337-abababab-key[0-9a-f]{8}-leaf3\.txt$/);
  assert.match(kitFilename(kit, k1, '-new'), /-leaf3-new\.txt$/);
});
