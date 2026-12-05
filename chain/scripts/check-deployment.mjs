// Checks a live deployment against the canonical per-contract build artifacts in out/ (run `forge build` first):
//   node chain/scripts/check-deployment.mjs <rpcUrl> [deployments/<chainId>.json]
// For every contract the on-chain runtime code must equal the artifact's deployedBytecode, with immutable slots
// masked in both and each slot required to hold the expected address. It also asserts that the deployment JSON's
// code hashes are the hashes of the on-chain code, that the pinned creation codes in app/lib equal the artifacts,
// and that each factory's predict() equals the app's local CREATE2 computation. Any mismatch exits 1.
import { readFileSync } from 'node:fs';
import { keccak_256 } from '../app/vendor/noble-hashes/sha3.js';
import { computeVaultAddress } from '../app/lib/create2.js';
import { KEYCOVE_CREATION_CODE } from '../app/lib/create2-params.js';
import { KEYCOVE_V2_CREATION_CODE } from '../app/lib/create2-v2-params.js';

const CHAIN = new URL('../', import.meta.url);
const rpc = process.argv[2];
if (!rpc) { console.error('usage: node chain/scripts/check-deployment.mjs <rpcUrl> [deployment.json]'); process.exit(2); }
const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const bytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const keccak = (u) => hex(keccak_256(u));
const word = (a) => a.toLowerCase().replace(/^0x/, '').padStart(64, '0');

async function call(method, params) {
  const r = await (await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })).json();
  if (r.error) throw new Error(`${method}: ${r.error.message}`);
  return r.result;
}
const artifact = (file, name) => JSON.parse(readFileSync(new URL(`out/${file}/${name}.json`, CHAIN), 'utf8'));
const chainId = Number(await call('eth_chainId', []));
const dep = JSON.parse(readFileSync(new URL(process.argv[3] || `deployments/${chainId}.json`, CHAIN), 'utf8'));
if (dep.chainId !== chainId) throw new Error(`deployment file is for chain ${dep.chainId}, rpc is chain ${chainId}`);

let bad = 0;
const fail = (m) => { bad++; console.error('FAIL', m); };

async function checkCode(label, address, art, expectedImmutables) {
  const live = bytes(await call('eth_getCode', [address, 'latest']));
  const want = bytes(art.deployedBytecode.object);
  if (live.length !== want.length) { fail(`${label}: code length ${live.length}, canonical ${want.length}`); return hex(live); }
  const refs = Object.values(art.deployedBytecode.immutableReferences || {}).flat();
  // Immutable values: every slot must be one of the expected addresses (as a left-padded word).
  const allowed = new Set((expectedImmutables || []).map((a) => '0x' + word(a)));
  for (const { start, length } of refs) {
    if (!allowed.has(hex(live.slice(start, start + length)))) fail(`${label}: immutable at ${start} holds ${hex(live.slice(start, start + length))}, not an expected address`);
    live.fill(0, start, start + length);
    want.fill(0, start, start + length);
  }
  if (keccak(live) !== keccak(want)) fail(`${label}: on-chain code differs from the canonical artifact (masked hash ${keccak(live)} vs ${keccak(want)})`);
  else console.log(`ok   ${label} ${address} == canonical artifact`);
  return null;
}

const ownFactory = '0x' + (await call('eth_call', [{ to: dep.mlDsaVerifier, data: '0x' + hex(keccak_256(Buffer.from('FACTORY()'))).slice(2, 10) }, 'latest'])).slice(26);

await checkCode('WotsMerkleVerifier', dep.verifier, artifact('WotsMerkleVerifier.sol', 'WotsMerkleVerifier'));
await checkCode('KeycoveFactory', dep.factory, artifact('KeycoveFactory.sol', 'KeycoveFactory'), [dep.verifier]);
await checkCode('MlDsa65Verifier', dep.mlDsaVerifier, artifact('MlDsa65Verifier.sol', 'MlDsa65Verifier'), [ownFactory]);
await checkCode('MLDSAKeyFactory', ownFactory, artifact('MLDSAKeyFactory.sol', 'MLDSAKeyFactory'));
await checkCode('KeycoveFactoryV2', dep.factoryV2, artifact('KeycoveFactoryV2.sol', 'KeycoveFactoryV2'), [dep.mlDsaVerifier, dep.verifier]);

for (const [k, a] of [['verifierCodeHash', dep.verifier], ['factoryCodeHash', dep.factory], ['mlDsaVerifierCodeHash', dep.mlDsaVerifier], ['factoryV2CodeHash', dep.factoryV2]]) {
  const h = keccak(bytes(await call('eth_getCode', [a, 'latest'])));
  if (h !== dep[k].toLowerCase()) fail(`${k} in the deployment JSON (${dep[k]}) is not the hash of the on-chain code (${h})`);
}

// Pinned creation codes equal the canonical artifacts' creation code (no constructor args: they are appended).
if (KEYCOVE_CREATION_CODE.toLowerCase() !== artifact('Keycove.sol', 'Keycove').bytecode.object.toLowerCase()) fail('app/lib/create2-params.js is not the canonical Keycove creation code');
if (KEYCOVE_V2_CREATION_CODE.toLowerCase() !== artifact('KeycoveV2.sol', 'KeycoveV2').bytecode.object.toLowerCase()) fail('app/lib/create2-v2-params.js is not the canonical KeycoveV2 creation code');

// predict() on chain equals the app's local computation.
const sel = (sig) => hex(keccak_256(Buffer.from(sig))).slice(2, 10);
const ps = '0x' + 'ab'.repeat(32), rt = '0x' + 'cd'.repeat(32), mk = '0x' + 'ef'.repeat(32);
const p1 = '0x' + (await call('eth_call', [{ to: dep.factory, data: `0x${sel('predict(bytes32,bytes32)')}${word(ps)}${word(rt)}` }, 'latest'])).slice(26);
const l1 = computeVaultAddress({ chainId, factory: dep.factory, verifier: dep.verifier, pubSeed: ps, root: rt });
if (p1.toLowerCase() !== l1.toLowerCase()) fail(`KeycoveFactory.predict ${p1} != app computation ${l1}`); else console.log(`ok   stage-1 predict == create2-params.js computation (${p1})`);

const g = ['0x' + '11'.padStart(40, '0'), '0x' + '22'.padStart(40, '0'), '0x' + '33'.padStart(40, '0')];
const p2 = '0x' + (await call('eth_call', [{ to: dep.factoryV2, data: `0x${sel('predict(bytes32,bytes32,bytes32,address[3])')}${word(mk)}${word(ps)}${word(rt)}${g.map(word).join('')}` }, 'latest'])).slice(26);
const args = [dep.mlDsaVerifier, dep.verifier, mk, ps, rt, ...g].map(word).join('');
const initHash = keccak(bytes(KEYCOVE_V2_CREATION_CODE + args));
const salt = keccak(bytes(chainId.toString(16).padStart(64, '0') + [mk, ps, rt, ...g].map(word).join('')));
const l2 = '0x' + keccak(bytes(`ff${dep.factoryV2.slice(2)}${salt.slice(2)}${initHash.slice(2)}`)).slice(-40);
if (p2.toLowerCase() !== l2.toLowerCase()) fail(`KeycoveFactoryV2.predict ${p2} != app computation ${l2}`); else console.log(`ok   V2 predict == create2-v2-params.js computation (${p2})`);

if (bad) { console.error(`${bad} check(s) failed`); process.exit(1); }
console.log('deployment matches the canonical build');
