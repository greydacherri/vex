// End-to-end flow for VexV2 against a local anvil (chain 31337) with the contracts from deployments/31337.json.
// Drives the app's own libraries (mldsa, wots, abi, kit, signer, vault, vault-v2, rpc) as the UI does; no browser.
//
//   anvil &                                   # fresh chain, default accounts
//   DEPLOYER_KEY=<anvil account 0 key> forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
//   node app/e2e/flow-v2.mjs
//
// Transactions are sent from anvil's unlocked dev accounts with eth_sendTransaction. Guardians are ordinary ECDSA
// accounts (anvil accounts 2-4). Every transaction's gasUsed is printed and must be under 16,777,216 (EIP-7825).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CHAINS } from '../config.js';
import { rpc } from '../lib/rpc.js';
import { deriveKey } from '../lib/wots.js';
import { keygen, keyHash, signAction as mlSign } from '../lib/mldsa.js';
import {
  encodeCreate, encodeCreateV2, encodeApproveRecovery, encodeFinalizeRecovery, encodeParamsV2, encodeExecuteV2,
  actionDigestV2, KIND_V2,
} from '../lib/abi.js';
import { sealKit, openKit } from '../lib/kit.js';
import {
  validateKit, freshKit, freshMainKit, freshRecoveryKit, newSeed, bytesToHex, checkSignable, KitInvalidError,
  LeafReuseError, RECOVERY_PROPOSE,
} from '../lib/signer.js';
import { parseUnits, formatUnits } from '../lib/units.js';
import {
  prepareAction, simulate, predictVault, getBalance, hasCode, KeyMismatchError, VaultAddressMismatchError,
  DigestMismatchError,
} from '../lib/vault.js';
import {
  readVaultV2, prepareActionV2, prepareRecovery, prepareRegistration, predictVaultV2, mainKeyFromKit, isRegistered,
  isRecoveryLeafUsed, RecoveryPendingError, TX_GAS_CAP, RECOVERY_DELAY, recoveryRejection,
} from '../lib/vault-v2.js';

const CHAIN_ID = Number(process.env.E2E_CHAIN || 31337); // E2E_CHAIN + E2E_RPC: run against an anvil fork of a deployed chain
const NET = { ...CHAINS[CHAIN_ID], chainId: CHAIN_ID, rpc: process.env.E2E_RPC || CHAINS[CHAIN_ID].rpc };
const { rpc: URL, factory, factoryV2, mlDsaVerifier } = NET;
const PW = 'e2e v2 correct horse battery';
const ETH = (s) => parseUnits(s, 18);
const NO_GUARDIANS = ['0x' + '00'.repeat(20), '0x' + '00'.repeat(20), '0x' + '00'.repeat(20)];
const hex = (n) => '0x' + BigInt(n).toString(16);
let step = 0;
const ok = (msg) => console.log(`  ok ${++step} - ${msg}`);
const gasLog = [];

async function receipt(hash) {
  for (let i = 0; i < 300; i++) {
    const r = await rpc(URL, 'eth_getTransactionReceipt', [hash]);
    if (r) return r;
    await new Promise((res) => setTimeout(res, 100));
  }
  throw new Error(`no receipt for ${hash}`);
}

/** Send, wait, print gasUsed and assert it is under the per-transaction cap. `expectRevert` for a revert on-chain. */
async function send(label, tx, { expectRevert = false } = {}) {
  const r = await receipt(await rpc(URL, 'eth_sendTransaction', [tx]));
  const gas = BigInt(r.gasUsed);
  gasLog.push([label, gas, r.status]);
  console.log(`     gasUsed ${gas.toString().padStart(9)}  ${label}${r.status === '0x1' ? '' : '  (reverted)'}`);
  assert.ok(gas < TX_GAS_CAP, `${label}: gasUsed ${gas} >= ${TX_GAS_CAP}`);
  if (tx.gas) assert.ok(BigInt(tx.gas) < TX_GAS_CAP, `${label}: gas limit ${tx.gas} >= cap`);
  assert.equal(r.status, expectRevert ? '0x0' : '0x1', `${label}: status ${r.status}`);
  return r;
}

const timed = (name, f) => { const t = Date.now(); const v = f(); console.log(`     (${name} ${Date.now() - t} ms)`); return v; };

/** Register a main key unless it already is (the app checks isRegistered first and skips). */
async function register(from, pk, label) {
  const tx = await prepareRegistration(URL, mlDsaVerifier, pk);
  if (tx === null) return null;
  await simulate(URL, { from, ...tx });
  return send(label, { from, ...tx });
}

/** Same order as the UI: open + validate kit -> sign -> (recovery: seal updated kit, user saves it) -> simulate -> send. */
async function mainAction(from, sealedMain, kind, fields, label) {
  const kit = validateKit(await openKit(sealedMain, PW), { chainId: CHAIN_ID, version: 2, role: 'main' });
  const p = await prepareActionV2({ url: URL, chainId: CHAIN_ID, kit, kind, fields });
  const tx = { from, to: kit.vault, data: p.calldata };
  await simulate(URL, tx);
  await send(label, tx);
  return p;
}

async function main() {
  // --- preflight
  assert.equal(Number(await rpc(URL, 'eth_chainId', [])), CHAIN_ID, `anvil must run on ${CHAIN_ID}`);
  const dep = JSON.parse(readFileSync(new globalThis.URL(`../../deployments/${CHAIN_ID}.json`, import.meta.url), 'utf8'));
  assert.equal(factoryV2.toLowerCase(), dep.factoryV2.toLowerCase(), `config.js factoryV2 must match deployments/${CHAIN_ID}.json`);
  assert.equal(mlDsaVerifier.toLowerCase(), dep.mlDsaVerifier.toLowerCase(), `config.js mlDsaVerifier must match deployments/${CHAIN_ID}.json`);
  for (const a of [factory, factoryV2, mlDsaVerifier]) assert.ok(await hasCode(URL, a), `${a} not deployed: run script/Deploy.s.sol first`);
  const [dev, alice, g1, g2, g3] = await rpc(URL, 'eth_accounts', []);
  ok(`anvil up, factoryV2 ${factoryV2}, ML-DSA verifier ${mlDsaVerifier}`);

  // --- keys: main K1 (ML-DSA-65), recovery R (WOTS+), next main K2; kits sealed before anything is sent
  const k1Seed = newSeed();
  const K1 = timed('ML-DSA keygen', () => keygen(k1Seed));
  const h1 = keyHash(K1.pk);
  const rSeed = newSeed();
  const R = timed('WOTS deriveKey', () => deriveKey(rSeed));
  const K2seed = newSeed();
  const K2 = keygen(K2seed);
  const h2 = keyHash(K2.pk);

  // --- register K1: one transaction under the cap; the second attempt is skipped (already registered)
  assert.equal(await isRegistered(URL, mlDsaVerifier, h1), false);
  await register(dev, K1.pk, 'register main key K1');
  assert.equal(await isRegistered(URL, mlDsaVerifier, h1), true);
  assert.equal(await prepareRegistration(URL, mlDsaVerifier, K1.pk), null);
  ok('registered K1 with one register(pk) tx (explicit gas limit); a second registration is skipped');

  // --- create the V2 vault at the locally computed address (no guardians yet)
  const args = { mainKeyHash: h1, recPubSeed: R.pubSeed, recRoot: R.root, guardians: NO_GUARDIANS };
  const vault = await predictVaultV2(URL, NET, args);
  await assert.rejects(predictVaultV2(URL, { ...NET, mlDsaVerifier: alice }, args), VaultAddressMismatchError);
  await assert.rejects(predictVaultV2(URL, { ...NET, chainId: 84532 }, args), VaultAddressMismatchError);
  let mainText = await sealKit(freshMainKit(CHAIN_ID, vault, k1Seed), PW);
  let recText = await sealKit(freshRecoveryKit(CHAIN_ID, vault, rSeed), PW);
  await send('factoryV2.create', { from: dev, to: factoryV2, data: encodeCreateV2(args) });
  const st0 = await readVaultV2(URL, vault);
  assert.equal(st0.mainKeyHash, h1);
  assert.equal(st0.nonce, 0n);
  assert.equal(st0.recHighestUsed, -1);
  ok(`V2 vault created at the predicted address ${vault}; a different verifier or chain id is refused`);

  // --- role confusion: each kit only in its own screen
  {
    const m = await openKit(mainText, PW);
    const r = await openKit(recText, PW);
    const s1 = freshKit(CHAIN_ID, vault, newSeed());
    assert.throws(() => validateKit(m, { chainId: CHAIN_ID, version: 2, role: 'recovery' }), /recovery-key kit.*main-key kit/);
    assert.throws(() => validateKit(m, CHAIN_ID), /stage-1.*main-key kit/);
    assert.throws(() => validateKit(r, { chainId: CHAIN_ID, version: 2, role: 'main' }), /main-key kit.*recovery-key kit/);
    assert.throws(() => validateKit(s1, { chainId: CHAIN_ID, version: 2, role: 'main' }), KitInvalidError);
    await assert.rejects(prepareActionV2({ url: URL, chainId: CHAIN_ID, kit: r, kind: 6, fields: {} }), KitInvalidError);
    await assert.rejects(prepareRecovery({ url: URL, chainId: CHAIN_ID, kit: m, key: R, newMainKeyHash: h2 }), KitInvalidError);
  }
  ok('main, recovery and stage-1 kits are each refused in the other screens');

  // --- deposit 1 ETH, digest cross-check, withdraw 0.4 with ML-DSA
  await send('deposit 1 ETH', { from: dev, to: vault, value: hex(ETH('1')) });
  await assert.rejects(
    prepareActionV2({ url: URL, chainId: 1, kit: { ...(await openKit(mainText, PW)), chainId: 1 }, kind: 0, fields: { to: alice, amount: ETH('0.4') } }),
    DigestMismatchError,
  );
  const aliceBefore = await getBalance(URL, alice);
  await mainAction(dev, mainText, KIND_V2.TransferETH, { to: alice, amount: ETH('0.4') }, 'execute TransferETH 0.4 (ML-DSA)');
  assert.equal(await getBalance(URL, vault), ETH('0.6'));
  assert.equal(await getBalance(URL, alice) - aliceBefore, ETH('0.4'));
  ok('deposited 1 ETH; wrong-chain digest refused; withdrew 0.4 ETH with the ML-DSA main key');

  // --- set guardians (3 anvil accounts: ordinary ECDSA addresses)
  await mainAction(dev, mainText, KIND_V2.SetGuardians, { guardians: [g1, g2, g3] }, 'execute SetGuardians');
  assert.deepEqual((await readVaultV2(URL, vault)).guardians, [g1, g2, g3].map((a) => a.toLowerCase()));
  ok('guardians set to anvil accounts 2-4');

  // --- recovery key proposes K2 (K2 registered first; K2's kit saved before anything is sent)
  await register(dev, K2.pk, 'register next main key K2');
  const k2Text = await sealKit(freshMainKit(CHAIN_ID, vault, K2seed), PW);
  {
    const kit = validateKit(await openKit(recText, PW), { chainId: CHAIN_ID, version: 2, role: 'recovery' });
    const p = await prepareRecovery({ url: URL, chainId: CHAIN_ID, kit, key: R, newMainKeyHash: h2 });
    assert.equal(p.leaf, 0);
    recText = await sealKit(p.kitAfter, PW); // saved BEFORE broadcast
    const tx = { from: alice, to: vault, data: p.calldata };
    await simulate(URL, tx);
    await send('proposeRecovery (recovery key, leaf 0)', tx);
    const st = await readVaultV2(URL, vault);
    assert.equal(st.pending.newMainKeyHash, h2);
    assert.equal(st.pending.source, 1);
    assert.equal(st.recHighestUsed, 0);
  }
  ok('recovery key proposed K2 with leaf 0 (kit re-sealed before broadcast)');

  // --- Migrate is refused by the app while a proposal is pending; then the main key cancels
  await assert.rejects(
    prepareActionV2({ url: URL, chainId: CHAIN_ID, kit: await openKit(mainText, PW), kind: KIND_V2.Migrate, fields: { newVault: alice, tokens: [] } }),
    (e) => e instanceof RecoveryPendingError && /Cancel it first/.test(e.message),
  );
  await mainAction(dev, mainText, KIND_V2.CancelRecovery, {}, 'execute CancelRecovery');
  assert.equal((await readVaultV2(URL, vault)).pending.eta, 0n);
  ok('Migrate refused while recovery is pending ("cancel first"); main key cancelled the proposal');

  // --- a recovery signature leaves the page, then the guardians' proposal lands first: the propose is mined,
  //     makes no proposal (RecoveryRejected, RecoveryPending) and burns leaf 1 on chain
  let burned;
  {
    const kit = await openKit(recText, PW);
    burned = await prepareRecovery({ url: URL, chainId: CHAIN_ID, kit, key: R, newMainKeyHash: h2 });
    assert.equal(burned.leaf, 1);
    recText = await sealKit(burned.kitAfter, PW); // saved: leaf 1 is burned from here on
  }
  await send('guardian 1 approveRecovery(K2)', { from: g1, to: vault, data: encodeApproveRecovery(h2) });
  assert.equal((await readVaultV2(URL, vault)).pending.eta, 0n);
  await send('guardian 2 approveRecovery(K2)', { from: g2, to: vault, data: encodeApproveRecovery(h2) });
  const stG = await readVaultV2(URL, vault);
  assert.equal(stG.pending.source, 2);
  assert.equal(stG.pending.newMainKeyHash, h2);
  const rj = await send('proposeRecovery while guardians pending (leaf 1)', { from: alice, to: vault, data: burned.calldata, gas: hex(1_000_000) });
  assert.deepEqual(recoveryRejection(rj, vault), { leaf: 1, reason: 'a recovery proposal was already pending' });
  assert.equal(await isRecoveryLeafUsed(URL, vault, 1), true);
  const stR = await readVaultV2(URL, vault);
  assert.equal(stR.pending.source, 2, 'the guardian proposal is untouched');
  assert.equal(stR.pending.newMainKeyHash, h2);
  await assert.rejects(simulate(URL, { from: alice, to: vault, data: burned.calldata }), /LeafUsed|InvalidSignature/);
  assert.deepEqual((await openKit(recText, PW)).revealed, [0, 1]);
  await assert.rejects(prepareRecovery({ url: URL, chainId: CHAIN_ID, kit: await openKit(recText, PW), key: R, newMainKeyHash: h1 }), RecoveryPendingError);
  ok('2 of 3 guardians proposed K2; the racing recovery propose was mined as RecoveryRejected (RecoveryPending) and burned leaf 1 on chain');

  // --- 48 h later anyone finalizes; never before
  const eta = stG.pending.eta;
  await rpc(URL, 'evm_increaseTime', [Number(RECOVERY_DELAY) - 120]);
  await rpc(URL, 'evm_mine', []);
  await assert.rejects(simulate(URL, { from: alice, to: vault, data: encodeFinalizeRecovery() }), /TooEarly/);
  await rpc(URL, 'evm_increaseTime', [120]);
  await rpc(URL, 'evm_mine', []);
  const ts = BigInt((await rpc(URL, 'eth_getBlockByNumber', ['latest', false])).timestamp);
  assert.ok(ts >= eta, 'eta reached');
  await send('finalizeRecovery', { from: alice, to: vault, data: encodeFinalizeRecovery() });
  assert.equal((await readVaultV2(URL, vault)).mainKeyHash, h2);
  ok('finalize refused before eta (TooEarly), accepted after 48 h; main key is now K2');

  // --- the old main key is refused (app and contract); the new main key withdraws
  await assert.rejects(
    prepareActionV2({ url: URL, chainId: CHAIN_ID, kit: await openKit(mainText, PW), kind: 0, fields: { to: alice, amount: 1n } }),
    KeyMismatchError,
  );
  {
    const st = await readVaultV2(URL, vault);
    const params = encodeParamsV2(0, { to: alice, amount: 1n });
    const sig = mlSign(K1.sk, actionDigestV2({ chainId: CHAIN_ID, vault, nonce: st.nonce, kind: 0, params }));
    await assert.rejects(simulate(URL, { from: dev, to: vault, data: encodeExecuteV2(0, params, K1.pk, sig) }), /WrongKey/);
  }
  mainText = k2Text;
  assert.equal(mainKeyFromKit(await openKit(mainText, PW)).hash, h2);
  await mainAction(dev, mainText, KIND_V2.TransferETH, { to: alice, amount: ETH('0.1') }, 'execute TransferETH 0.1 (new main key K2)');
  assert.equal(await getBalance(URL, vault), ETH('0.5'));
  ok('old main key K1 refused (app: not the current key; vault: WrongKey); new main key K2 withdrew 0.1 ETH');

  // --- an earlier main key can never come back: the app refuses to sign a proposal for K1 (the vault would reject it)
  await assert.rejects(
    prepareRecovery({ url: URL, chainId: CHAIN_ID, kit: await openKit(recText, PW), key: R, newMainKeyHash: h1 }),
    /main key of this vault before/,
  );
  ok('a recovery proposal back to the earlier main key K1 is refused before signing (usedMainKey)');

  // --- next recovery attempt, to a fresh key K3: the burned leaf 1 is not reused for a different key hash
  const K3 = keygen(newSeed());
  const h3 = keyHash(K3.pk);
  await register(dev, K3.pk, 'register main key K3');
  {
    const kit = await openKit(recText, PW);
    const p = await prepareRecovery({ url: URL, chainId: CHAIN_ID, kit, key: R, newMainKeyHash: h3 });
    assert.equal(p.leaf, 2);
    assert.equal(p.retry, false);
    assert.throws(() => checkSignable(kit, 1, p.digestHex, RECOVERY_PROPOSE, 0), LeafReuseError);
    recText = await sealKit(p.kitAfter, PW);
    const tx = { from: alice, to: vault, data: p.calldata };
    await simulate(URL, tx);
    await send('proposeRecovery (recovery key, leaf 2)', tx);
    assert.equal((await readVaultV2(URL, vault)).pending.source, 1);
    await mainAction(dev, mainText, KIND_V2.CancelRecovery, {}, 'execute CancelRecovery (K2)');
    assert.equal((await readVaultV2(URL, vault)).pending.eta, 0n);
  }
  ok('next recovery proposal skipped burned leaf 1 and used leaf 2; K2 cancelled it');

  // --- a stage-1 vault migrates all its funds into a new V2 vault
  const s1Seed = newSeed();
  const S1 = timed('WOTS deriveKey (stage-1 key)', () => deriveKey(s1Seed));
  const v1 = await predictVault(URL, NET, S1.pubSeed, S1.root);
  let s1Text = await sealKit(freshKit(CHAIN_ID, v1, s1Seed), PW);
  await send('stage-1 factory.create', { from: dev, to: factory, data: encodeCreate(S1.pubSeed, S1.root) });
  await send('deposit 0.7 ETH (stage-1 vault)', { from: dev, to: v1, value: hex(ETH('0.7')) });
  const r2Seed = newSeed();
  const R2 = timed('WOTS deriveKey (new recovery key)', () => deriveKey(r2Seed));
  const args2 = { mainKeyHash: h2, recPubSeed: R2.pubSeed, recRoot: R2.root, guardians: NO_GUARDIANS };
  const target = await predictVaultV2(URL, NET, args2);
  await sealKit(freshRecoveryKit(CHAIN_ID, target, r2Seed), PW); // new kits saved before anything is sent
  await sealKit(freshMainKit(CHAIN_ID, target, K2seed), PW);
  await send('factoryV2.create (migration target)', { from: dev, to: factoryV2, data: encodeCreateV2(args2) });
  {
    const kit = validateKit(await openKit(s1Text, PW), CHAIN_ID);
    const p = await prepareAction({ url: URL, chainId: CHAIN_ID, kit, key: S1, kind: 3, fields: { newVault: target, tokens: [] } });
    s1Text = await sealKit(p.kitAfter, PW); // saved before broadcast
    const tx = { from: dev, to: v1, data: p.calldata };
    await simulate(URL, tx);
    await send('stage-1 execute Migrate -> V2 vault', tx);
  }
  assert.equal(await getBalance(URL, v1), 0n);
  assert.equal(await getBalance(URL, target), ETH('0.7'));
  ok(`stage-1 vault ${v1} migrated ${formatUnits(ETH('0.7'))} ETH into new V2 vault ${target}`);

  console.log('\n  gasUsed per transaction (cap 16,777,216):');
  for (const [label, gas, status] of gasLog) console.log(`    ${gas.toString().padStart(9)}  ${label}${status === '0x1' ? '' : ' (reverted)'}`);
  console.log(`\nPASS ${step} checks, ${gasLog.length} transactions, max gasUsed ${gasLog.reduce((m, [, g]) => (g > m ? g : m), 0n)}`);
}

main().catch((e) => {
  console.error('\nFAIL', e);
  process.exit(1);
});
