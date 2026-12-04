import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sealKit, openKit, KitFormatError, KitPasswordError } from '../lib/kit.js';

const kit = {
  v: 1, chainId: 46630, vault: '0x' + 'ab'.repeat(20), seed: '11'.repeat(32),
  nextLeaf: 3, revealed: [0, 1, 2], revealedDigests: { 0: '0x' + '01'.repeat(32) },
};

test('seal/open round-trip and format', async () => {
  const t = await sealKit(kit, 'correct horse');
  assert.match(t, /^QK1\.600000\.[\w-]{22}\.[\w-]{16}\.[\w-]+$/);
  assert.deepEqual(await openKit(t, 'correct horse'), kit);
});

test('NFKC-normalised password', async () => {
  const t = await sealKit(kit, '\uFB01x'); // ligature fi
  assert.deepEqual(await openKit(t, 'fix'), kit);
});

test('wrong password -> KitPasswordError', async () => {
  const t = await sealKit(kit, 'pw1');
  await assert.rejects(openKit(t, 'pw2'), KitPasswordError);
});

test('malformed text -> KitFormatError', async () => {
  const t = await sealKit(kit, 'pw');
  await assert.rejects(openKit(t.slice(0, 40), 'pw'), KitFormatError);
  await assert.rejects(openKit('QV1.' + t.slice(4), 'pw'), KitFormatError);
  await assert.rejects(openKit('', 'pw'), KitFormatError);
  await assert.rejects(openKit(t.replace('.600000.', '.5.'), 'pw'), KitFormatError);
});

test('tampered ciphertext fails as password error', async () => {
  const t = await sealKit(kit, 'pw');
  const bad = t.slice(0, -2) + (t.endsWith('AA') ? 'BB' : 'AA');
  await assert.rejects(openKit(bad, 'pw'), KitPasswordError);
});
