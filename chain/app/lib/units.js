// Address checks (EIP-55) and decimal <-> integer amount conversion. No floats anywhere.
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';

const enc = new TextEncoder();

export function toChecksumAddress(a) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new TypeError('not an address');
  const lower = a.slice(2).toLowerCase();
  const h = keccak_256(enc.encode(lower));
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const nib = (h[i >> 1] >> (i % 2 ? 0 : 4)) & 15;
    out += nib >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

/** Returns the checksummed address, or throws with a user-facing message. */
export function parseAddress(input, what = 'Address') {
  const a = String(input ?? '').trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error(`${what} must be 0x followed by 40 hex characters.`);
  const mixed = a.slice(2) !== a.slice(2).toLowerCase() && a.slice(2) !== a.slice(2).toUpperCase();
  const cs = toChecksumAddress(a);
  if (mixed && cs !== a) throw new Error(`${what} has a wrong checksum (typo?).`);
  return cs;
}

export const sameAddress = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
export const isZeroAddress = (a) => /^0x0{40}$/i.test(String(a));

/** "1.5" with 18 decimals -> 1500000000000000000n. Rejects signs, exponents, excess precision. */
export function parseUnits(input, decimals = 18) {
  const s = String(input ?? '').trim();
  const m = /^(\d*)(?:\.(\d*))?$/.exec(s);
  if (!s || !m || (m[1] === '' && !m[2])) throw new Error('Amount must be a positive decimal number.');
  const frac = m[2] || '';
  if (frac.length > decimals) throw new Error(`Amount has more than ${decimals} decimals.`);
  return BigInt((m[1] || '0') + frac.padEnd(decimals, '0'));
}

export function formatUnits(v, decimals = 18) {
  const n = BigInt(v);
  const neg = n < 0n;
  const s = (neg ? -n : n).toString().padStart(decimals + 1, '0');
  const int = s.slice(0, s.length - decimals);
  const frac = s.slice(s.length - decimals).replace(/0+$/, '');
  return (neg ? '-' : '') + int + (frac ? '.' + frac : '');
}

/** The most decimals a token can have and still allow 1 whole unit within uint256 (10^77 < 2^256 < 10^78). */
export const MAX_DECIMALS = 77;

/**
 * The answer of an ERC-20 decimals() eth_call -> an integer 0..77, or null (unknown: refuse rather than guess).
 * Only an exact 32-byte word counts: empty data ('0x', e.g. no code or an empty fallback), short or long data, and
 * values above 77 are unknown. Never read an empty answer as 0 decimals.
 */
export function parseDecimals(hex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(hex)) return null;
  const v = BigInt(hex);
  return v <= BigInt(MAX_DECIMALS) ? Number(v) : null;
}

/** A token amount for display: formatted with its decimals, or base units with a note when the decimals are unknown. */
export function formatTokenAmount(v, decimals, symbol = '') {
  const sym = symbol ? ` ${symbol}` : '';
  if (!Number.isInteger(decimals)) return `${BigInt(v)} base units${sym} (unknown decimals)`;
  return `${formatUnits(v, decimals)}${sym}`;
}

/** Recipient guard for withdrawals: valid address, not zero, not the vault itself. */
export function checkRecipient(to, vault) {
  const a = parseAddress(to, 'Recipient');
  if (isZeroAddress(a)) throw new Error('Refusing to send to the zero address (funds would be burned).');
  if (sameAddress(a, vault)) throw new Error('Refusing to send to the vault itself.');
  return a;
}
