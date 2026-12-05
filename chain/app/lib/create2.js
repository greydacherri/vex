// Vault address computed locally (CREATE2), so the app never takes a vault address from the RPC on
// trust. Mirrors QVaultFactory.predict:
//   salt         = keccak256(abi.encode(chainId, pubSeed, root))
//   initCodeHash = keccak256(QVault.creationCode ++ abi.encode(verifier, pubSeed, root))
//   vault        = keccak256(0xff ++ factory ++ salt ++ initCodeHash)[12:]
// QVault's creation code is pinned in create2-params.js (rendered from the forge export).
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { QVAULT_CREATION_CODE } from './create2-params.js';
import { bytesToHex, hexToBytes } from './signer.js';

const ADDR = /^0x[0-9a-fA-F]{40}$/;
const b32 = (v) => (v instanceof Uint8Array ? v : hexToBytes(v, 32));
const word = (n) => { const w = new Uint8Array(32); w.set(hexToBytes('0x' + BigInt(n).toString(16).padStart(64, '0')), 0); return w; };
const addrWord = (a) => { const w = new Uint8Array(32); w.set(hexToBytes(a, 20), 12); return w; };
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

const CREATION = hexToBytes(QVAULT_CREATION_CODE);

/** keccak256(abi.encode(chainId, pubSeed, root)) as 0x hex: the factory's CREATE2 salt. */
export function vaultSalt(chainId, pubSeed, root) {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new TypeError('chainId must be a positive integer');
  return bytesToHex(keccak_256(concat(word(chainId), b32(pubSeed), b32(root))));
}

/** Lower-case address QVaultFactory at `factory` (with `verifier`) deploys the vault for (pubSeed, root) to. */
export function computeVaultAddress({ chainId, factory, verifier, pubSeed, root }) {
  if (typeof factory !== 'string' || !ADDR.test(factory)) throw new TypeError('factory must be an address');
  if (typeof verifier !== 'string' || !ADDR.test(verifier)) throw new TypeError('verifier must be an address');
  const salt = hexToBytes(vaultSalt(chainId, pubSeed, root), 32);
  const initCodeHash = keccak_256(concat(CREATION, addrWord(verifier), b32(pubSeed), b32(root)));
  const h = keccak_256(concat(new Uint8Array([0xff]), hexToBytes(factory, 20), salt, initCodeHash));
  return bytesToHex(h.slice(12));
}
