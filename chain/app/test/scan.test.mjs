import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanEvm, scanBtc, detectKind, ScanInputError } from '../lib/scan.js';

const ADDR = '0x' + 'ab'.repeat(20);
const realFetch = globalThis.fetch;
const calls = [];
function stub(fn) {
  calls.length = 0;
  globalThis.fetch = async (url, init) => { calls.push(url); return fn(url, init); };
}
test.afterEach(() => { globalThis.fetch = realFetch; });
const rpcOk = (result) => ({ ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id: 1, result }) });
const RPCS = [{ name: 'A', url: 'https://a.example' }, { name: 'B', url: 'https://b.example' }];

test('scanEvm: nonce 0x0 not exposed, 0x5 exposed', async () => {
  stub((url) => rpcOk(url.startsWith('https://a') ? '0x0' : '0x5'));
  const r = await scanEvm(ADDR, RPCS);
  assert.deepEqual(r, [{ name: 'A', nonce: 0, exposed: false }, { name: 'B', nonce: 5, exposed: true }]);
});

test('scanEvm: one RPC failing still returns the others', async () => {
  stub((url) => { if (url.startsWith('https://a')) throw new Error('down'); return rpcOk('0x1'); });
  const r = await scanEvm(ADDR, RPCS);
  assert.equal(r[0].name, 'A');
  assert.ok(r[0].error);
  assert.equal(r[0].exposed, undefined);
  assert.deepEqual(r[1], { name: 'B', nonce: 1, exposed: true });
});

test('scanEvm: rejects bad input and wrong EIP-55 checksum', async () => {
  stub(() => rpcOk('0x0'));
  await assert.rejects(scanEvm('0x1234', RPCS), ScanInputError);
  await assert.rejects(scanEvm('hello', RPCS), ScanInputError);
  await assert.rejects(scanEvm('0xabABaBaBABabABabAbAbABAbABabababaBaBABaB', RPCS), ScanInputError); // bad checksum
  await scanEvm('0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB', RPCS); // good checksum
  assert.equal(calls.length, 2);
});

test('scanBtc: taproot exposed without a request', async () => {
  stub(() => { throw new Error('no fetch expected'); });
  const r = await scanBtc('bc1p' + 'q'.repeat(58));
  assert.deepEqual(r, { exposed: true, reason: 'taproot' });
  assert.equal(calls.length, 0);
});

test('scanBtc: spent outputs exposed, none spent not exposed', async () => {
  const body = (n) => ({ ok: true, status: 200, json: async () => ({ chain_stats: { spent_txo_count: n } }) });
  const a = '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2';
  stub(() => body(2));
  assert.deepEqual(await scanBtc(a), { exposed: true, reason: 'spent' });
  assert.equal(calls[0], `https://mempool.space/api/address/${a}`);
  stub(() => body(0));
  assert.deepEqual(await scanBtc(a), { exposed: false, reason: 'unspent-hash' });
});

test('scanBtc: invalid address throws ScanInputError; HTTP error throws', async () => {
  stub(() => ({ ok: false, status: 500, json: async () => ({}) }));
  await assert.rejects(scanBtc('nope'), ScanInputError);
  await assert.rejects(scanBtc('bc1q' + '!'.repeat(38)), ScanInputError);
  await assert.rejects(scanBtc('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2'), /HTTP 500/);
});

test('detectKind', () => {
  assert.equal(detectKind(ADDR), 'evm');
  assert.equal(detectKind('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'), 'btc');
  assert.equal(detectKind('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2'), 'btc');
  assert.equal(detectKind('zzz'), null);
});
