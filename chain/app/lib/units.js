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

/** Recipient guard for withdrawals: valid address, not zero, not the vault itself. */
export function checkRecipient(to, vault) {
  const a = parseAddress(to, 'Recipient');
  if (isZeroAddress(a)) throw new Error('Refusing to send to the zero address (funds would be burned).');
  if (sameAddress(a, vault)) throw new Error('Refusing to send to the vault itself.');
  return a;
}
