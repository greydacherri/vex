import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseUnits, formatUnits, parseAddress, toChecksumAddress, checkRecipient } from '../lib/units.js';

test('parseUnits / formatUnits are exact', () => {
  assert.equal(parseUnits('0.4'), 400000000000000000n);
  assert.equal(parseUnits('1'), 10n ** 18n);
  assert.equal(parseUnits('.5', 6), 500000n);
  assert.equal(formatUnits(600000000000000000n), '0.6');
  assert.equal(formatUnits(0n), '0');
  assert.equal(formatUnits(1234567n, 6), '1.234567');
  for (const bad of ['', '.', '-1', '1e18', '1,5', 'abc', '0.1234567']) assert.throws(() => parseUnits(bad, 6), Error, bad);
});

test('EIP-55 checksum', () => {
  const a = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  assert.equal(toChecksumAddress(a.toLowerCase()), a);
  assert.equal(parseAddress(a.toLowerCase()), a);
  assert.throws(() => parseAddress('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD'), /checksum/);
});

test('checkRecipient refuses zero address and the vault itself', () => {
  const vault = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  assert.throws(() => checkRecipient('0x' + '0'.repeat(40), vault), /zero address/);
  assert.throws(() => checkRecipient(vault.toLowerCase(), vault), /vault itself/);
  assert.equal(checkRecipient('0x' + '12'.repeat(20), vault), toChecksumAddress('0x' + '12'.repeat(20)));
});
