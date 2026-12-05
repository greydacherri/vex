// ML-DSA-65 (FIPS 204), pure mode, empty context, over the vendored noble implementation.
// The message is the 32-byte action digest; the on-chain verifier checks the same thing.
import { ml_dsa65 } from '../vendor/noble-post-quantum/ml-dsa.js';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';

export const PK_BYTES = 1952;
export const SIG_BYTES = 3309;

const toHex = (b) => '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const isBytes = (a, n) => a instanceof Uint8Array && a.length === n;

function check(name, a, n) {
  if (!isBytes(a, n)) throw new Error(`${name} must be ${n} bytes`);
}

// FIPS 204 ML-DSA.KeyGen from the 32-byte seed xi.
export function keygen(seed32) {
  check('seed', seed32, 32);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed32);
  return { pk: publicKey, sk: secretKey };
}

// Deterministic (rnd = 32 zero bytes), pure, empty context.
export function sign(sk, digest32) {
  check('digest', digest32, 32);
  return ml_dsa65.sign(digest32, sk, { extraEntropy: false });
}

// Never throws on malformed input: a wrong length is simply "not valid".
export function verify(pk, digest32, sig) {
  if (!isBytes(pk, PK_BYTES) || !isBytes(digest32, 32) || !isBytes(sig, SIG_BYTES)) return false;
  return ml_dsa65.verify(sig, digest32, pk);
}

export function keyHash(pk) {
  check('pk', pk, PK_BYTES);
  return toHex(keccak_256(pk));
}
