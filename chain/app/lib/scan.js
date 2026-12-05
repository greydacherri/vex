// Exposure scanner: has an address already revealed its public key on-chain?
// Read-only; the only network calls are the listed RPCs / the mempool.space API.
import { rpc } from './rpc.js';
import { parseAddress } from './units.js';

export class ScanInputError extends Error {
  constructor(message) { super(message); this.name = 'ScanInputError'; }
}

const EVM_RE = /^0x[0-9a-fA-F]{40}$/;
const B58 = '[1-9A-HJ-NP-Za-km-z]';
const BTC_LEGACY_RE = new RegExp(`^[13]${B58}{25,34}$`);
const BECH32 = '[023456789acdefghjklmnpqrstuvwxyz]';
const BTC_SEGWIT_RE = new RegExp(`^bc1q${BECH32}{38,58}$`); // bc1q: 42 (P2WPKH) or 62 (P2WSH) chars total; length check is loose
const BTC_TAPROOT_RE = new RegExp(`^bc1p${BECH32}{58}$`);

const normBtc = (a) => (/^bc1/i.test(a) ? a.toLowerCase() : a);

/** 'evm' | 'btc' | null, by shape only. */
export function detectKind(input) {
  const a = String(input ?? '').trim();
  if (EVM_RE.test(a)) return 'evm';
  const b = normBtc(a);
  if (BTC_LEGACY_RE.test(b) || BTC_SEGWIT_RE.test(b) || BTC_TAPROOT_RE.test(b)) return 'btc';
  return null;
}

export async function scanEvm(address, rpcs) {
  const a = String(address ?? '').trim();
  if (!EVM_RE.test(a)) throw new ScanInputError('Enter a 20-byte address: 0x followed by 40 hex characters.');
  let addr;
  try { addr = parseAddress(a); } catch (e) { throw new ScanInputError(e.message); }
  return Promise.all(rpcs.map(async ({ name, url }) => {
    try {
      const hex = await rpc(url, 'eth_getTransactionCount', [addr, 'latest']);
      if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(hex)) throw new Error('Unexpected RPC result');
      const nonce = Number(BigInt(hex));
      return { name, nonce, exposed: nonce > 0 };
    } catch (e) {
      return { name, error: e && e.message ? e.message : String(e) };
    }
  }));
}

export async function scanBtc(address, api = 'https://mempool.space/api') {
  const a = normBtc(String(address ?? '').trim());
  if (BTC_TAPROOT_RE.test(a)) return { exposed: true, reason: 'taproot' };
  if (!BTC_LEGACY_RE.test(a) && !BTC_SEGWIT_RE.test(a)) {
    throw new ScanInputError('Enter a mainnet Bitcoin address starting with 1, 3, bc1q or bc1p.');
  }
  let res;
  try { res = await fetch(`${api}/address/${a}`); } catch (e) { throw new Error(`Network error: ${e && e.message ? e.message : e}`); }
  if (!res.ok) throw new Error(`Bitcoin API error (HTTP ${res.status})`);
  const body = await res.json();
  const spent = body && body.chain_stats && body.chain_stats.spent_txo_count;
  if (!Number.isInteger(spent)) throw new Error('Unexpected Bitcoin API response');
  return spent > 0 ? { exposed: true, reason: 'spent' } : { exposed: false, reason: 'unspent-hash' };
}
