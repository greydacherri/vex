// EIP-6963 wallet discovery: announced wallets are listed, one can be chosen, and window.ethereum stays the fallback.
import test from 'node:test';
import assert from 'node:assert/strict';

const target = new EventTarget();
globalThis.addEventListener = target.addEventListener.bind(target);
globalThis.dispatchEvent = target.dispatchEvent.bind(target);
const fake = (name) => ({ name, request: async ({ method }) => (method === 'eth_chainId' ? '0xb626' : [name]), on() {}, removeListener() {} });
globalThis.ethereum = fake('legacy');
// A wallet answers requestProvider by announcing itself.
target.addEventListener('eip6963:requestProvider', () => {
  for (const [rdns, name] of [['com.okex.wallet', 'OKX Wallet'], ['io.metamask', 'MetaMask']]) {
    const ev = new Event('eip6963:announceProvider');
    ev.detail = { info: { rdns, name, uuid: rdns }, provider: fake(name) };
    target.dispatchEvent(ev);
  }
});
const wallet = await import('../lib/wallet.js');

test('lists every announced wallet', () => {
  assert.deepEqual(wallet.wallets(), [{ id: 'com.okex.wallet', name: 'OKX Wallet' }, { id: 'io.metamask', name: 'MetaMask' }]);
});

test('with several wallets and no choice, the browser default (window.ethereum) is used', () => {
  assert.equal(wallet.chosenWallet(), null);
  assert.equal(wallet.provider().name, 'legacy');
});

test('a chosen wallet is used for every request', async () => {
  wallet.chooseWallet('com.okex.wallet');
  assert.equal(wallet.provider().name, 'OKX Wallet');
  assert.equal(await wallet.connect(), 'OKX Wallet');
  assert.throws(() => wallet.chooseWallet('not.installed'), /not installed/);
  assert.equal(wallet.provider().name, 'OKX Wallet');
});
