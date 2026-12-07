// actionFailure: a mined stage-1 execute whose transfer failed emits ActionFailed(nonce, kind, reason).
import test from 'node:test';
import assert from 'node:assert/strict';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { actionFailure } from '../lib/vault.js';

const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const sel = (s) => hex(keccak_256(new TextEncoder().encode(s)).slice(0, 4));
const w = (v) => BigInt(v).toString(16).padStart(64, '0');
const VAULT = '0x' + 'aa'.repeat(20);
const TOPIC = hex(keccak_256(new TextEncoder().encode('ActionFailed(uint256,uint8,bytes)')));

// data = abi.encode(uint8 kind, bytes reason) (nonce is indexed)
const log = (reasonHex, address = VAULT) => {
  const r = reasonHex.replace(/^0x/, '');
  return { address, topics: [TOPIC, '0x' + w(1)], data: '0x' + w(0) + w(64) + w(r.length / 2) + r.padEnd(Math.ceil(r.length / 64) * 64, '0') };
};

test('actionFailure decodes the vault error in ActionFailed', () => {
  assert.match(actionFailure({ logs: [log(sel('TransferFailed()'))] }, VAULT), /^TransferFailed/);
});

test('actionFailure: empty reason (out of the action gas) still reports a failure', () => {
  assert.match(actionFailure({ logs: [log('0x')] }, VAULT), /gas budget|without a reason/);
});

test('actionFailure: null for a successful action or another contract\'s log', () => {
  assert.equal(actionFailure({ logs: [] }, VAULT), null);
  assert.equal(actionFailure({ logs: [log(sel('TransferFailed()'), '0x' + 'bb'.repeat(20))] }, VAULT), null);
});
