// EIP-1193 wallet wiring. Wallets are found through EIP-6963 (each installed wallet announces itself: OKX Wallet,
// MetaMask, Rabby, ...), with window.ethereum / window.okxwallet as the fallback for wallets that do not announce.
// When several wallets are installed the user picks one (wallets() + chooseWallet(), shown in the header).
// The wallet only sends transactions; every read goes to the configured RPC through rpc.js.
import { CHAINS } from '../config.js';

const hexId = (id) => '0x' + Number(id).toString(16);
const STORE_KEY = 'vex.wallet';

/** id (rdns, else uuid) -> { info: { name, rdns, uuid }, provider } */
const announced = new Map();
const listListeners = new Set();
// Declared before the announce listener below: wallets announce synchronously while this module loads.
let changeHandler = null;
let bound = null;
let chosen = null;
try { chosen = globalThis.localStorage?.getItem(STORE_KEY) ?? null; } catch { chosen = null; }

if (typeof globalThis.addEventListener === 'function') {
  globalThis.addEventListener('eip6963:announceProvider', (ev) => {
    const d = ev && ev.detail;
    if (!d || !d.info || !d.provider || typeof d.provider.request !== 'function') return;
    const id = String(d.info.rdns || d.info.uuid || d.info.name);
    announced.set(id, { info: { name: String(d.info.name || id), rdns: d.info.rdns, uuid: d.info.uuid }, provider: d.provider });
    rebind();
    for (const f of listListeners) f();
  });
  globalThis.dispatchEvent(new Event('eip6963:requestProvider'));
}

/** Installed wallets that announced themselves: [{ id, name }]. */
export function wallets() {
  return [...announced].map(([id, w]) => ({ id, name: w.info.name }));
}

/** The id of the wallet in use, or null for the browser default (window.ethereum). */
export function chosenWallet() {
  return chosen && announced.has(chosen) ? chosen : (announced.size === 1 ? [...announced.keys()][0] : null);
}

/** Use the announced wallet `id` from now on (remembered in this browser). */
export function chooseWallet(id) {
  if (!announced.has(id)) throw new Error('That wallet is not installed or not enabled.');
  chosen = id;
  try { globalThis.localStorage?.setItem(STORE_KEY, id); } catch { /* private mode: keep it for this page only */ }
  rebind();
}

/** Call `f` whenever a wallet announces itself (to refresh a wallet picker). */
export function onWalletsChange(f) { listListeners.add(f); }

export function provider() {
  const id = chosenWallet();
  const p = id ? announced.get(id).provider : (globalThis.ethereum ?? globalThis.okxwallet);
  if (!p || typeof p.request !== 'function') {
    throw new Error('No browser wallet found. Install or enable a browser wallet (OKX Wallet, MetaMask, ...) to send transactions.');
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

/**
 * eth_call through the wallet's own node, on `chainId` (switching the wallet there if needed). Used to simulate
 * calldata that carries a signature: the app's configured RPC is a public endpoint that also supplies the nonce
 * the signature was made for, so it must neither receive the signature nor be the only check that it is current.
 */
export async function walletCall(chainId, tx) {
  if ((await walletChainId()) !== Number(chainId)) await switchChain(chainId);
  return provider().request({ method: 'eth_call', params: [tx, 'latest'] });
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

/** Listen for account and chain changes of the wallet in use (moves along when another wallet is chosen). */
export function onChange(handler) {
  changeHandler = handler;
  rebind();
}
function rebind() {
  if (!changeHandler) return;
  let p = null;
  try { p = provider(); } catch { p = null; }
  if (p === bound) return;
  if (bound && typeof bound.removeListener === 'function') {
    bound.removeListener('accountsChanged', changeHandler);
    bound.removeListener('chainChanged', changeHandler);
  }
  bound = p;
  if (p && typeof p.on === 'function') {
    p.on('accountsChanged', changeHandler);
    p.on('chainChanged', changeHandler);
  }
  changeHandler();
}
