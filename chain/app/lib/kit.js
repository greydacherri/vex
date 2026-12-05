// VX1 key kit: PBKDF2-HMAC-SHA256 -> AES-256-GCM, same construction as the offline page's QV1 backup.
const PREFIX = 'VX1';
// Kits sealed before the project was renamed carry the prefix QK1 or KC1; they are refused with a message that says so.
const OLD_PREFIXES = ['QK1', 'KC1'];
export const OLD_KIT_MESSAGE = 'This kit uses an old format (QK1/KC1); Vex kits start with VX1.';
const ITER = 600000;
const enc = new TextEncoder();
const dec = new TextDecoder();

export class KitFormatError extends Error {
  constructor(msg = 'Malformed key kit') { super(msg); this.name = 'KitFormatError'; }
}
export class KitPasswordError extends Error {
  constructor(msg = 'Wrong password or corrupted kit') { super(msg); this.name = 'KitPasswordError'; }
}

function b64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64(str) {
  if (!/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) throw new KitFormatError();
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

async function deriveKey(password, salt, iterations) {
  const subtle = globalThis.crypto.subtle;
  const base = await subtle.importKey('raw', enc.encode(String(password).normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

export async function sealKit(kit, password) {
  const c = globalThis.crypto;
  const salt = c.getRandomValues(new Uint8Array(16));
  const iv = c.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, ITER);
  const ad = enc.encode(`${PREFIX}.${ITER}`);
  const ct = new Uint8Array(await c.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, key, enc.encode(JSON.stringify(kit))));
  return [PREFIX, ITER, b64(salt), b64(iv), b64(ct)].join('.');
}

export async function openKit(text, password) {
  if (typeof text !== 'string') throw new KitFormatError();
  const parts = text.replace(/\s+/g, '').split('.');
  if (OLD_PREFIXES.includes(parts[0])) throw new KitFormatError(OLD_KIT_MESSAGE);
  if (parts.length !== 5 || parts[0] !== PREFIX) throw new KitFormatError();
  const iter = Number(parts[1]);
  if (!Number.isInteger(iter) || iter < 100000 || iter > 10000000) throw new KitFormatError();
  const salt = unb64(parts[2]);
  const iv = unb64(parts[3]);
  const ct = unb64(parts[4]);
  if (salt.length !== 16 || iv.length !== 12 || ct.length < 17) throw new KitFormatError();
  const key = await deriveKey(password, salt, iter);
  const ad = enc.encode(`${PREFIX}.${iter}`);
  let pt;
  try {
    pt = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: ad }, key, ct);
  } catch {
    throw new KitPasswordError();
  }
  try {
    return JSON.parse(dec.decode(pt));
  } catch {
    throw new KitFormatError();
  }
}
