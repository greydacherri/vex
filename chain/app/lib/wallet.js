// EIP-1193 wallet wiring (window.ethereum). The wallet only sends transactions; every read goes
// to the configured RPC through rpc.js.
import { CHAINS } from '../config.js';

const hexId = (id) => '0x' + Number(id).toString(16);

export function provider() {
  const p = globalThis.ethereum;
  if (!p || typeof p.request !== 'function') {
    throw new Error('No browser wallet found. Install or enable an EIP-1193 wallet to send transactions.');
  }
  return p;
}

export async function connect() {
  const accounts = await provider().request({ method: 'eth_requestAccounts' });
  if (!accounts || !accounts.length) throw new Error('The wallet returned no account.');
  return accounts[0];
}

export async function walletChainId() {
  return Number(await provider().request({ method: 'eth_chainId' }));
}

export async function switchChain(chainId) {
  const p = provider();
  try {
    await p.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: hexId(chainId) }] });
  } catch (e) {
    if (e && e.code === 4902) { // unknown chain: offer to add it
      const c = CHAINS[chainId];
      await p.request({
        method: 'wallet_addEthereumChain',
        params: [{
          chainId: hexId(chainId),
          chainName: c.name,
          rpcUrls: [c.rpc],
          nativeCurrency: { name: c.currency, symbol: c.currency, decimals: 18 },
          ...(c.explorer ? { blockExplorerUrls: [c.explorer] } : {}),
        }],
      });
    } else {
      throw e;
    }
  }
  const now = await walletChainId();
  if (now !== Number(chainId)) throw new Error(`The wallet is on chain ${now}, not ${chainId}.`);
}

/** Make sure the wallet is on `chainId`, then send. Returns the tx hash. */
export async function sendTransaction(chainId, { from, to, data, value, gas }) {
  if ((await walletChainId()) !== Number(chainId)) await switchChain(chainId);
  const tx = { from, to };
  if (data) tx.data = data;
  if (value) tx.value = '0x' + BigInt(value).toString(16);
  if (gas) tx.gas = gas; // explicit limit: register(pk) only, the RPC estimate + 10% (vault-v2.js gasLimitFor)
  return provider().request({ method: 'eth_sendTransaction', params: [tx] });
}

export function onChange(handler) {
  const p = globalThis.ethereum;
  if (p && typeof p.on === 'function') {
    p.on('accountsChanged', handler);
    p.on('chainChanged', handler);
  }
}
