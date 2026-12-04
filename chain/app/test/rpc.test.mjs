import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rpc, RpcError } from '../lib/rpc.js';

const stub = (body, ok = true) => {
  globalThis.fetch = async (url, init) => {
    stub.last = { url, body: JSON.parse(init.body) };
    return { ok, status: ok ? 200 : 500, json: async () => body };
  };
};

test('returns result and sends JSON-RPC 2.0 request', async () => {
  stub({ jsonrpc: '2.0', id: 1, result: '0xb626' });
  assert.equal(await rpc('http://x', 'eth_chainId', []), '0xb626');
  assert.equal(stub.last.body.method, 'eth_chainId');
  assert.equal(stub.last.body.jsonrpc, '2.0');
});

test('node error becomes RpcError with its message', async () => {
  stub({ jsonrpc: '2.0', id: 1, error: { code: 3, message: 'execution reverted' } });
  await assert.rejects(rpc('http://x', 'eth_call', []), (e) => e instanceof RpcError && e.message === 'execution reverted' && e.code === 3);
});

test('network failure becomes RpcError', async () => {
  globalThis.fetch = async () => { throw new Error('offline'); };
  await assert.rejects(rpc('http://x', 'eth_call', []), RpcError);
});
