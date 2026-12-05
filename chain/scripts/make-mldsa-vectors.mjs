// Generates the ML-DSA-65 test vectors for chain/test/MlDsa65Verifier.t.sol:
//
//   chain/test/vectors/mldsa65-acvp.json    NIST ACVP ML-DSA-sigVer-FIPS204, ML-DSA-65, external
//                                           interface, pure (not HashML-DSA): all 15 cases of the
//                                           group, copied from the vendored library's test data.
//                                           Usage: node make-mldsa-vectors.mjs acvp <upstream test/mldsa/acvp.json>
//
//   chain/test/vectors/mldsa65-digest.json  Pure ML-DSA-65, EMPTY context, 32-byte message (the shape
//                                           the vault signs), produced by an independent implementation
//                                           (Node's crypto, OpenSSL 3.5+). Keys come from fixed seeds;
//                                           signing is hedged, so signatures differ between runs.
//                                           Usage: node make-mldsa-vectors.mjs digest
//
//   chain/test/vectors/mldsa65.json         What the browser app produces: key from a fixed seed, deterministic
//                                           signatures over three digests (all-zero, all-0xff, a keccak hash),
//                                           from the vendored noble implementation (app/lib/mldsa.js).
//                                           Reproducible byte for byte. Usage: node make-mldsa-vectors.mjs js
import { readFileSync, writeFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { keccak_256 } from '../app/vendor/noble-hashes/sha3.js';

const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const out = (name, obj) => {
  writeFileSync(new URL(`../test/vectors/${name}`, import.meta.url), JSON.stringify(obj, null, 1) + '\n');
  console.log('wrote', name);
};

function acvp(path) {
  const src = JSON.parse(readFileSync(path, 'utf8'));
  const g = src.mldsa65.external;
  const n = g.tcId.length;
  for (const k of ['pk', 'msg', 'ctx', 'sig', 'passed', 'reason']) {
    if (g[k].length !== n) throw new Error(`column ${k} has ${g[k].length} rows, want ${n}`);
  }
  out('mldsa65-acvp.json', {
    source: src.source,
    via: 'https://github.com/skalenetwork/mldsa-solidity @ 088fee22dcacfc788fbf79bcc1b62daf4f26a5cf test/mldsa/acvp.json (.mldsa65.external)',
    group: 'ML-DSA-65, signatureInterface external, preHash pure',
    tcId: g.tcId, pk: g.pk, msg: g.msg, ctx: g.ctx, sig: g.sig, passed: g.passed, reason: g.reason,
  });
}

// PKCS#8 DER prefix for a seed-only ML-DSA-65 key (RFC 9881); the 32-byte test seed ξ follows it. No key material here.
const PKCS8_SEED_PREFIX = Buffer.from('3034020100300b060960864801650304031204228020', 'hex');
function keyFromSeed(seed) {
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_SEED_PREFIX, seed]), format: 'der', type: 'pkcs8' });
  const pub = createPublicKey(priv);
  const raw = Buffer.from(pub.export({ format: 'jwk' }).pub, 'base64url');
  if (raw.length !== 1952) throw new Error('unexpected public key length');
  return { priv, pub, raw };
}
const flip = (b, byte, bit = 0) => { const c = Buffer.from(b); c[byte] ^= 1 << bit; return c; };

function digest() {
  const keys = [1, 2, 3].map((i) => keyFromSeed(Buffer.from(keccak_256(new TextEncoder().encode(`QVAULT-MLDSA-SEED-${i}`)))));
  const msg = (i) => Buffer.from(keccak_256(new TextEncoder().encode(`QVAULT-MLDSA-DIGEST-${i}`)));
  const cases = [];
  const add = (_signer, pk, m, sig, passed, reason) => {
    // Every case gives its expected result under the generating implementation too.
    const pub = createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', pub: pk.toString('base64url') }, format: 'jwk' });
    if (verify(null, m, pub, sig) !== passed) throw new Error(`self-check failed: ${reason}`);
    cases.push({ pk: hex(pk), digest: hex(m), sig: hex(sig), passed, reason });
  };
  for (let k = 0; k < keys.length; k++) {
    for (let j = 0; j < 2; j++) {
      const m = msg(k * 2 + j);
      add(keys[k], keys[k].raw, m, sign(null, m, keys[k].priv), true, `key ${k}, digest ${k * 2 + j}: valid`);
    }
  }
  const [a, b] = keys;
  const m = msg(100);
  const s = sign(null, m, a.priv);
  add(a, a.raw, m, s, true, 'key 0, digest 100: valid (base of the tampered cases below)');
  add(a, a.raw, msg(101), s, false, 'other digest');
  add(a, a.raw, flip(m, 31, 7), s, false, 'digest last bit flipped');
  add(a, b.raw, m, s, false, 'signature by key 0 under key 1');
  add(a, a.raw, m, flip(s, 0), false, 'c~ first byte flipped');
  add(a, a.raw, m, flip(s, 47, 7), false, 'c~ last byte flipped');
  add(a, a.raw, m, flip(s, 48), false, 'z first byte flipped');
  add(a, a.raw, m, flip(s, 1500, 3), false, 'z middle byte flipped');
  add(a, a.raw, m, flip(s, 3247, 7), false, 'z last byte flipped');
  add(a, a.raw, m, flip(s, 3308), false, 'hint row counts byte flipped');
  add(a, a.raw, m, Buffer.alloc(3309), false, 'all-zero signature');
  add(a, a.raw, m, sign(null, m, b.priv), false, 'signature by key 1 under key 0');
  out('mldsa65-digest.json', {
    generator: 'chain/scripts/make-mldsa-vectors.mjs digest (Node crypto / OpenSSL ML-DSA-65, pure, empty context)',
    seeds: 'keccak256("QVAULT-MLDSA-SEED-<i>"), i = 1, 2, 3 (FIPS 204 KeyGen seed xi)',
    pk: cases.map((c) => c.pk), digest: cases.map((c) => c.digest), sig: cases.map((c) => c.sig),
    passed: cases.map((c) => c.passed), reason: cases.map((c) => c.reason),
  });
}

async function js() {
  const { keygen, sign, verify, keyHash } = await import('../app/lib/mldsa.js');
  const seed = Buffer.from(keccak_256(new TextEncoder().encode('QVAULT-MLDSA-JS-SEED')));
  const { pk, sk } = keygen(seed);
  const digests = [Buffer.alloc(32), Buffer.alloc(32, 0xff), Buffer.from(keccak_256(new TextEncoder().encode('QVAULT-MLDSA-JS-DIGEST')))];
  const cases = digests.map((d) => {
    const sig = sign(sk, d);
    if (!verify(pk, d, sig)) throw new Error('self-check failed');
    return { digest: hex(d), sig: hex(sig) };
  });
  out('mldsa65.json', {
    generator: 'chain/scripts/make-mldsa-vectors.mjs js (vendored @noble/post-quantum, deterministic signing, empty context)',
    seed: hex(seed), pk: hex(pk), pkHash: keyHash(pk), cases,
  });
}

const [mode, arg] = process.argv.slice(2);
if (mode === 'acvp') acvp(arg);
else if (mode === 'digest') digest();
else if (mode === 'js') await js();
else { console.error('usage: make-mldsa-vectors.mjs acvp <acvp.json> | digest | js'); process.exit(2); }
