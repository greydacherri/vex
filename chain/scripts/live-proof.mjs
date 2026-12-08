// Live, no-funds proof that the deployed ML-DSA-65 verifier and V2 factory work, using only eth_call (nothing is
// sent, no key or funds needed on the target chain):
//   node chain/scripts/live-proof.mjs <rpcUrl> [localAnvilRpc=http://127.0.0.1:8545]
//
// 1. A fresh ML-DSA-65 key is made here (app/lib/mldsa.js) and signs a random 32-byte digest.
// 2. The key's precomputed data contracts (runtime = 0x00 ‖ data, the same bytes on every chain) are produced by
//    registering the key on a local anvil running deployments/31337.json (one local transaction).
// 3. On the target chain, the deployed verifier is called through eth_call with those data contracts placed at the
//    target factory's CREATE2 addresses as a state override:
//      verify(pk, digest, sig)               must be true,
//      verify with one signature byte flipped must be false,
//      verify without the override          must be false (the key is not registered there),
//    and the deployed VexFactoryV2.create() is simulated with the same override from a random address: the address
//    it returns must equal predict() and the app's local CREATE2 computation.
// Any mismatch exits 1. The local anvil needs the reference deployment (see chain/README.md, "Run the tests").
import { readFileSync } from 'node:fs';
import { keccak_256 } from '../app/vendor/noble-hashes/sha3.js';
import { keygen, sign, verify as verifyLocal, keyHash } from '../app/lib/mldsa.js';
import { encodeCreateV2 } from '../app/lib/abi.js';
import { computeVaultAddressV2 } from '../app/lib/create2.js';

const CHAIN = new URL('../', import.meta.url);
const target = process.argv[2];
const local = process.argv[3] || 'http://127.0.0.1:8545';
if (!target) { console.error('usage: node chain/scripts/live-proof.mjs <rpcUrl> [localAnvilRpc]'); process.exit(2); }

const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const bytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const sel = (sig) => hex(keccak_256(Buffer.from(sig))).slice(2, 10);
const word = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const pad32 = (h) => { const s = h.replace(/^0x/, ''); return s.padEnd(Math.ceil(s.length / 64) * 64, '0'); };
const ML_DSA_65 = '1'; // ParamSet.wrap(1) in src/vendor/mldsa/IMLDSAVerifier.sol

async function call(url, method, params) {
  const r = await (await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })).json();
  if (r.error) throw new Error(`${method} @ ${url}: ${r.error.message}`);
  return r.result;
}
const ethCall = (url, to, data, override, from) => call(url, 'eth_call', [{ to, data, ...(from ? { from } : {}) }, 'latest', ...(override ? [override] : [])]);
const addr = (ret) => '0x' + ret.slice(-40);

// verify(bytes pk, bytes32 digest, bytes sig)
function encodeVerify(pk, digest, sig) {
  const pkHex = hex(pk).slice(2); const sigHex = hex(sig).slice(2);
  const pkOff = 3 * 32; const sigOff = pkOff + 32 + pad32(pkHex).length / 2;
  return '0x' + sel('verify(bytes,bytes32,bytes)') + word(pkOff.toString(16)) + word(hex(digest)) + word(sigOff.toString(16))
    + word((pk.length).toString(16)) + pad32(pkHex) + word((sig.length).toString(16)) + pad32(sigHex);
}
const encodeRegister = (pk) => '0x' + sel('register(bytes)') + word('20') + word(pk.length.toString(16)) + pad32(hex(pk).slice(2));
const dataAddresses = async (url, factory, h) => {
  const r = await ethCall(url, factory, '0x' + sel('addressesOf(uint8,bytes32)') + word(ML_DSA_65) + word(h));
  return ['0x' + r.slice(26, 66), '0x' + r.slice(90, 130)];
};

let bad = 0;
const ok = (cond, msg) => { console.log(`${cond ? 'ok  ' : 'FAIL'} ${msg}`); if (!cond) bad++; };

// --- target chain
const chainId = Number(await call(target, 'eth_chainId', []));
const dep = JSON.parse(readFileSync(new URL(`deployments/${chainId}.json`, CHAIN), 'utf8'));
const block = Number(await call(target, 'eth_blockNumber', []));
console.log(`chain ${chainId}, block ${block}, verifier ${dep.mlDsaVerifier}, factoryV2 ${dep.factoryV2}`);

// --- 1. fresh key, signature
const { pk, sk } = keygen(rand(32));
const h = keyHash(pk);
const digest = rand(32);
const sig = sign(sk, digest);
ok(verifyLocal(pk, digest, sig), `fresh ML-DSA-65 key ${h.slice(0, 18)}…, signature verifies locally (${sig.length} bytes)`);

// --- 2. its data contracts, from a local registration
const localDep = JSON.parse(readFileSync(new URL('deployments/31337.json', CHAIN), 'utf8'));
const [from] = await call(local, 'eth_accounts', []);
const tx = await call(local, 'eth_sendTransaction', [{ from, to: localDep.mlDsaVerifier, data: encodeRegister(pk), gas: '0xf42400' }]);
for (let i = 0; i < 100 && !(await call(local, 'eth_getTransactionReceipt', [tx])); i++) await new Promise((r) => setTimeout(r, 100));
const localFactory = addr(await ethCall(local, localDep.mlDsaVerifier, '0x' + sel('FACTORY()')));
const localData = await dataAddresses(local, localFactory, h);
const codes = await Promise.all(localData.map((a) => call(local, 'eth_getCode', [a, 'latest'])));
ok(codes.every((c) => c.length > 2 && c.startsWith('0x00')), `data contracts made locally: ${codes.map((c) => (c.length - 2) / 2).join(' + ')} bytes, each starting with STOP`);

// --- 3. the deployed contracts, through eth_call
const factory = addr(await ethCall(target, dep.mlDsaVerifier, '0x' + sel('FACTORY()')));
const targetData = await dataAddresses(target, factory, h);
const override = Object.fromEntries(targetData.map((a, i) => [a, { code: codes[i] }]));
const isTrue = (r) => BigInt(r) === 1n;
ok(!isTrue(await ethCall(target, dep.mlDsaVerifier, '0x' + sel('isRegistered(bytes32)') + word(h))), 'the key is not registered on the target chain (nothing was sent there)');
ok(!isTrue(await ethCall(target, dep.mlDsaVerifier, encodeVerify(pk, digest, sig))), 'verify without the override: false');
ok(isTrue(await ethCall(target, dep.mlDsaVerifier, encodeVerify(pk, digest, sig), override)), 'verify(pk, digest, sig) on the deployed verifier, key data as state override: TRUE');
const flipped = Uint8Array.from(sig); flipped[1000] ^= 0x01;
ok(!isTrue(await ethCall(target, dep.mlDsaVerifier, encodeVerify(pk, digest, flipped), override)), 'same call with one signature byte flipped: false');
const otherDigest = rand(32);
ok(!isTrue(await ethCall(target, dep.mlDsaVerifier, encodeVerify(pk, otherDigest, sig), override)), 'same signature over another digest: false');

// create() simulated from a random address, with the same override
const args = { mainKeyHash: h, recPubSeed: rand(32), recRoot: rand(32), guardians: ['0x' + '00'.repeat(20), '0x' + '00'.repeat(20), '0x' + '00'.repeat(20)] };
const createData = encodeCreateV2(args);
const predictData = '0x' + sel('predict(bytes32,bytes32,bytes32,address[3])') + createData.slice(10);
const simulated = addr(await ethCall(target, dep.factoryV2, createData, override, hex(rand(20))));
const predicted = addr(await ethCall(target, dep.factoryV2, predictData, override));
const computed = computeVaultAddressV2({ chainId, factoryV2: dep.factoryV2, mlDsaVerifier: dep.mlDsaVerifier, recoveryVerifier: dep.verifier, ...args });
ok(simulated.toLowerCase() === predicted.toLowerCase() && predicted.toLowerCase() === computed.toLowerCase(),
  `factoryV2.create() simulated from a random address returns ${simulated} == predict() == the app's local CREATE2`);

console.log(bad ? `\n${bad} check(s) failed` : `\nlive proof passed on chain ${chainId} at block ${block}`);
process.exit(bad ? 1 : 0);
