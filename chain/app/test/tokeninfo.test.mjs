// tokenInfo (lib/vault.js) against a fake JSON-RPC token: decimals() must be one 32-byte word 0..77, else null.
// An empty '0x' answer (a contract with an empty fallback) must never become 0 decimals.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { tokenInfo } from '../lib/vault.js';
import { formatTokenAmount, parseDecimals } from '../lib/units.js';

const URL_ = 'http://fake.rpc';
const TOKEN = '0x' + '70'.repeat(20);
const HOLDER = '0x' + 'ab'.repeat(20);
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
let decimalsAnswer; // string result, or { revert: true }

beforeEach(() => { decimalsAnswer = '0x' + word(6); });

globalThis.fetch = async (_url, req) => {
  const { id, method, params } = JSON.parse(req.body);
  const ok = (result) => ({ ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id, result }) });
  if (method === 'eth_getCode') return ok('0x6080');
  if (method !== 'eth_call') throw new Error(`fake rpc: unexpected ${method}`);
  const data = params[0].data;
  if (data === '0x313ce567') { // decimals()
    if (decimalsAnswer && decimalsAnswer.revert) {
      return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id, error: { code: 3, message: 'execution reverted', data: '0x' } }) };
    }
    return ok(decimalsAnswer);
  }
  if (data === '0x95d89b41') return ok('0x' + Buffer.from('USDC').toString('hex').padEnd(64, '0')); // symbol() bytes32-style
  if (data.startsWith('0x70a08231')) return ok('0x' + word(1_500_000n)); // balanceOf
  throw new Error(`fake rpc: unexpected call ${data}`);
};

test('tokenInfo: a valid 32-byte decimals word is used', async () => {
  assert.deepEqual(await tokenInfo(URL_, TOKEN, HOLDER), { decimals: 6, symbol: 'USDC', balance: 1_500_000n });
  decimalsAnswer = '0x' + word(0);
  assert.equal((await tokenInfo(URL_, TOKEN, HOLDER)).decimals, 0); // a real 0-decimals token answers a full word
});

test('tokenInfo: empty "0x", short data, more than one word, > 77 and a revert give decimals null, never 0', async () => {
  for (const a of ['0x', '0x06', '0x' + word(6) + word(0), '0x' + word(78), { revert: true }]) {
    decimalsAnswer = a;
    const t = await tokenInfo(URL_, TOKEN, HOLDER);
    assert.equal(t.decimals, null, JSON.stringify(a));
    assert.equal(t.balance, 1_500_000n);
  }
});

test('formatTokenAmount shows base units with a note when decimals are unknown; parseDecimals is the same rule', () => {
  assert.equal(formatTokenAmount(1_500_000n, 6, 'USDC'), '1.5 USDC');
  assert.equal(formatTokenAmount(1_500_000n, null, 'USDC'), '1500000 base units USDC (unknown decimals)');
  assert.equal(formatTokenAmount(5n, null), '5 base units (unknown decimals)');
  assert.equal(parseDecimals('0x'), null);
  assert.equal(parseDecimals('0x' + word(18)), 18);
});
