// Generates chain/test/vectors/wots.json, the shared vectors the Solidity verifier is tested against.
import { writeFileSync } from 'node:fs';
import { deriveKey, sign, verify } from '../app/lib/wots.js';
import { keccak_256 } from '../app/vendor/noble-hashes/sha3.js';

const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const seed = new Uint8Array(32).fill(1);
const { pubSeed, root, leafPks } = deriveKey(seed);

const cases = [0, 7, 1023].map((leaf) => {
  const digest = keccak_256(new TextEncoder().encode(`KEYCOVE-VECTOR-${leaf}`));
  const sig = sign(seed, pubSeed, leafPks, leaf, digest);
  if (!verify(pubSeed, root, digest, sig)) throw new Error(`self-check failed for leaf ${leaf}`);
  return { digest: hex(digest), leaf, chains: sig.chains.map(hex), path: sig.path.map(hex) };
});

const out = new URL('../test/vectors/wots.json', import.meta.url);
writeFileSync(out, JSON.stringify({ seed: hex(seed), pubSeed: hex(pubSeed), root: hex(root), cases }, null, 2) + '\n');
console.log('wrote vectors, root', hex(root));
