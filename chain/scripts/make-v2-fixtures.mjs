// Generates chain/test/vectors/v2-fixtures.json: ML-DSA-65 keys and signatures for the exact action digests that
// chain/test/QVaultV2.t.sol produces. Solidity cannot sign ML-DSA and the tests do not use ffi, so the signatures are
// precomputed here. Every case is computed independently of the contract, from the formula in the plan:
//
//   digest = keccak256(abi.encode(keccak256("QVAULT_V2_ACTION"), chainId, vault, nonce, uint8 kind, keccak256(params)))
//
// with params = abi.encode of the kind's fields. The tests deploy the vault at VAULT on chain CHAIN_ID and assert
// vault.digest(kind, params) == the case digest (and the Solidity-built params == the case params) before using a
// signature, so any drift between this file and the contract fails loudly.
//
// Signing is deterministic (app/lib/mldsa.js: pure ML-DSA-65, empty context), so the output is reproducible byte
// for byte. Usage: node chain/scripts/make-v2-fixtures.mjs
//
// Extending (later tasks): add a key to KEYS and/or a case to CASES. A case names its signing key, the vault nonce
// it is signed at, the kind and the params; its name is the JSON key the tests read (.cases.<name>.*).
import { writeFileSync } from 'node:fs';
import { keccak_256 } from '../app/vendor/noble-hashes/sha3.js';
import { keygen, sign, verify, keyHash } from '../app/lib/mldsa.js';

// ── Fixed environment (must match QVaultV2.t.sol) ───────────────────────────────────────────────
const CHAIN_ID = 46630n;
const VAULT = '0x7100000000000000000000000000000000000001';
const TOKEN = '0x7100000000000000000000000000000000000002'; // MockERC20
const NR_TOKEN = '0x7100000000000000000000000000000000000003'; // NoReturnERC20
const NEW_VAULT = '0x7100000000000000000000000000000000000004'; // migration target (no code)
const REENTER = '0x7100000000000000000000000000000000000005'; // re-entering receiver
const REJECT = '0x7100000000000000000000000000000000000006'; // receiver that reverts
const ALICE = '0x00000000000000000000000000000000000a11ce';
const NOCODE = '0x000000000000000000000000000000000000beef';

const KIND = { TransferETH: 0, TransferERC20: 1, RotateMain: 2, Migrate: 3, SetRecovery: 4, SetGuardians: 5, CancelRecovery: 6 };
const ETHER = 10n ** 18n;

// ── Minimal ABI encoding (static words + one dynamic address[]) ─────────────────────────────────
const enc = new TextEncoder();
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const concat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
function uint(v) {
  v = BigInt(v);
  if (v < 0n || v >= 1n << 256n) throw new Error('uint256 out of range');
  return Buffer.from(v.toString(16).padStart(64, '0'), 'hex');
}
function address(a) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error(`bad address ${a}`);
  return Buffer.concat([Buffer.alloc(12), Buffer.from(a.slice(2), 'hex')]);
}
function bytes32(b) {
  const buf = typeof b === 'string' ? Buffer.from(b.slice(2), 'hex') : Buffer.from(b);
  if (buf.length !== 32) throw new Error('bytes32 must be 32 bytes');
  return buf;
}
// abi.encode(address, address[]): head = (address, offset 0x40), tail = (length, items).
const encAddrAddrArray = (a, list) => concat(address(a), uint(64), uint(list.length), ...list.map(address));

const P = {
  TransferETH: (to, amount) => concat(address(to), uint(amount)),
  TransferERC20: (token, to, amount) => concat(address(token), address(to), uint(amount)),
  RotateMain: (h) => bytes32(h),
  Migrate: (newVault, tokens) => encAddrAddrArray(newVault, tokens),
};

const ACTION_TAG = keccak_256(enc.encode('QVAULT_V2_ACTION'));
const actionDigest = (nonce, kind, params) =>
  Buffer.from(keccak_256(concat(ACTION_TAG, uint(CHAIN_ID), address(VAULT), uint(nonce), uint(kind), keccak_256(params))));

// ── Keys (FIPS 204 KeyGen from fixed 32-byte seeds) ──────────────────────────────────────────────
//   main          the vault's initial main key (registered in setUp)
//   next          a second key (registered in setUp): RotateMain target, and a "wrong key" signer
//   unregistered  never registered: RotateMain to it must fail
const KEYS = {};
for (const name of ['main', 'next', 'unregistered']) {
  const seed = Buffer.from(keccak_256(enc.encode(`QVAULT-V2-TEST-KEY-${name}`)));
  const { pk, sk } = keygen(seed);
  KEYS[name] = { seed, pk, sk, pkHash: keyHash(pk) };
}

// ── Cases: { key, nonce, kind, params } ─────────────────────────────────────────────────────────
const CASES = {
  eth_transfer: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(ALICE, (3n * ETHER) / 2n) },
  eth_transfer_n1: { key: 'main', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, 2n * ETHER) },
  eth_transfer_by_next: { key: 'next', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(ALICE, (3n * ETHER) / 2n) },
  eth_too_much: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(ALICE, 11n * ETHER) },
  eth_rejected: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(REJECT, ETHER) },
  eth_reenter: { key: 'main', nonce: 0, kind: KIND.TransferETH, params: P.TransferETH(REENTER, ETHER) },
  erc20_transfer: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(TOKEN, ALICE, 40n * ETHER) },
  erc20_noreturn: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(NR_TOKEN, ALICE, 25n * ETHER) },
  erc20_nocode: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(NOCODE, ALICE, 1n) },
  erc20_insufficient: { key: 'main', nonce: 0, kind: KIND.TransferERC20, params: P.TransferERC20(TOKEN, ALICE, 1000n * ETHER) },
  rotate_next: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(KEYS.next.pkHash) },
  rotate_unregistered: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(KEYS.unregistered.pkHash) },
  rotate_same: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(KEYS.main.pkHash) },
  rotate_zero: { key: 'main', nonce: 0, kind: KIND.RotateMain, params: P.RotateMain(Buffer.alloc(32)) },
  main_after_rotate: { key: 'main', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  next_after_rotate: { key: 'next', nonce: 1, kind: KIND.TransferETH, params: P.TransferETH(ALICE, ETHER) },
  migrate: { key: 'main', nonce: 0, kind: KIND.Migrate, params: P.Migrate(NEW_VAULT, [TOKEN, NR_TOKEN]) },
  migrate_nocode: { key: 'main', nonce: 0, kind: KIND.Migrate, params: P.Migrate(NEW_VAULT, [NOCODE]) },
};

const keys = {};
for (const [name, k] of Object.entries(KEYS)) keys[name] = { seed: hex(k.seed), pk: hex(k.pk), pkHash: k.pkHash };

const cases = {};
for (const [name, c] of Object.entries(CASES)) {
  const k = KEYS[c.key];
  if (!k) throw new Error(`${name}: unknown key ${c.key}`);
  const d = actionDigest(c.nonce, c.kind, c.params);
  const sig = sign(k.sk, d);
  if (!verify(k.pk, d, sig)) throw new Error(`${name}: self-check failed`);
  cases[name] = { key: c.key, nonce: c.nonce, kind: c.kind, params: hex(c.params), digest: hex(d), sig: hex(sig) };
}

const out = {
  generator: 'chain/scripts/make-v2-fixtures.mjs (app/lib/mldsa.js: pure ML-DSA-65, empty context, deterministic)',
  digest: 'keccak256(abi.encode(keccak256("QVAULT_V2_ACTION"), chainId, vault, nonce, uint8 kind, keccak256(params)))',
  seeds: 'keccak256("QVAULT-V2-TEST-KEY-<name>") (FIPS 204 KeyGen seed xi)',
  chainId: Number(CHAIN_ID),
  vault: VAULT,
  keys,
  cases,
};
writeFileSync(new URL('../test/vectors/v2-fixtures.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log(`wrote v2-fixtures.json: ${Object.keys(keys).length} keys, ${Object.keys(cases).length} cases`);
