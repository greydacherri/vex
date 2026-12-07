// End-to-end flow against a local anvil (chain 31337) with the factory from deployments/31337.json.
// Drives the app's own libraries (wots, abi, kit, signer, vault, rpc) exactly as the UI does; no browser.
//
//   anvil &                                   # fresh chain, default accounts
//   DEPLOYER_KEY=<anvil account 0 key> forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
//   node app/e2e/flow.mjs
//
// Transactions are sent from anvil's unlocked dev account with eth_sendTransaction.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CHAINS } from '../config.js';
import { rpc } from '../lib/rpc.js';
import { deriveKey } from '../lib/wots.js';
import { encodeCreate } from '../lib/abi.js';
import { sealKit, openKit, KitPasswordError, KitFormatError } from '../lib/kit.js';
import { validateKit, freshKit, newSeed, bytesToHex, KitInvalidError } from '../lib/signer.js';
import { checkRecipient, parseUnits, formatUnits } from '../lib/units.js';
import {
  prepareAction, simulate, waitReceipt, predictVault, readVault, getBalance, hasCode, isKeyUsed,
  isLeafUsed, DigestMismatchError, KeyMismatchError, VaultAddressMismatchError, kitFilename,
} from '../lib/vault.js';

const CHAIN_ID = Number(process.env.E2E_CHAIN || 31337); // E2E_CHAIN + E2E_RPC: run against an anvil fork of a deployed chain
const NET = { ...CHAINS[CHAIN_ID], chainId: CHAIN_ID, rpc: process.env.E2E_RPC || CHAINS[CHAIN_ID].rpc };
const { rpc: URL, factory } = NET;
const PW = 'e2e correct horse battery';
const ETH = (s) => parseUnits(s, 18);
let step = 0;
const ok = (msg) => console.log(`  ok ${++step} - ${msg}`);

async function send(tx) {
  const hash = await rpc(URL, 'eth_sendTransaction', [tx]);
  return waitReceipt(URL, hash, { intervalMs: 200 });
}

function derive(seed) {
  const t = Date.now();
  const key = deriveKey(seed);
  console.log(`     (deriveKey ${Date.now() - t} ms)`);
  return key;
}

/** Same order as the UI: sign -> seal updated kit (user saves it) -> simulate -> broadcast. */
async function execute(from, sealed, kind, fields) {
  const kit = validateKit(await openKit(sealed.text, PW), CHAIN_ID);
  const p = await prepareAction({ url: URL, chainId: CHAIN_ID, kit, key: sealed.key, kind, fields });
  const resealed = await sealKit(p.kitAfter, PW); // saved BEFORE anything is broadcast
  const tx = { from, to: kit.vault, data: p.calldata };
  await simulate(URL, tx);
  await send(tx);
  return { p, sealed: { ...sealed, text: resealed } };
}

async function main() {
  // --- preflight
  assert.equal(Number(await rpc(URL, 'eth_chainId', [])), CHAIN_ID, `anvil must run on ${CHAIN_ID}`);
  const dep = JSON.parse(readFileSync(new globalThis.URL(`../../deployments/${CHAIN_ID}.json`, import.meta.url), 'utf8'));
  assert.equal(factory.toLowerCase(), dep.factory.toLowerCase(), `config.js factory must match deployments/${CHAIN_ID}.json`);
  assert.ok(await hasCode(URL, factory), 'factory not deployed: run script/Deploy.s.sol against anvil first');
  const [dev, alice] = await rpc(URL, 'eth_accounts', []);
  ok(`anvil up, factory ${factory}`);

  // --- create vault
  const seed = newSeed();
  const key = derive(seed);
  const vault = await predictVault(URL, NET, key.pubSeed, key.root);
  let sealed = { key, text: await sealKit(freshKit(CHAIN_ID, vault, seed), PW) };
  assert.match(sealed.text, /^VX1\.600000\./);
  await send({ from: dev, to: factory, data: encodeCreate(key.pubSeed, key.root) });
  assert.ok(await hasCode(URL, vault));
  const st0 = await readVault(URL, vault);
  assert.equal(bytesToHex(st0.root), bytesToHex(key.root));
  assert.equal(st0.nonce, 0n);
  ok(`vault created at predicted address ${vault}`);

  // --- the vault address is computed locally; an RPC/config disagreement is refused
  await assert.rejects(predictVault(URL, { ...NET, verifier: alice }, key.pubSeed, key.root), VaultAddressMismatchError);
  await assert.rejects(predictVault(URL, { ...NET, chainId: 84532 }, key.pubSeed, key.root), VaultAddressMismatchError);
  ok('local CREATE2 address matches factory.predict; a different verifier or chain id is refused');

  // --- kit integrity
  const parts = sealed.text.split('.');
  const ct = parts[4];
  parts[4] = ct.slice(0, 10) + (ct[10] === 'A' ? 'B' : 'A') + ct.slice(11);
  await assert.rejects(openKit(parts.join('.'), PW), KitPasswordError);
  await assert.rejects(openKit(sealed.text.slice(0, 50), PW), KitFormatError);
  await assert.rejects(openKit(sealed.text, 'wrong password'), KitPasswordError);
  assert.throws(() => validateKit({ ...freshKit(CHAIN_ID, vault, seed) }, 84532), KitInvalidError);
  ok('tampered kit fails to open; wrong password and wrong chain are refused');

  // --- deposit 1 ETH
  await send({ from: dev, to: vault, value: '0x' + ETH('1').toString(16) });
  assert.equal(await getBalance(URL, vault), ETH('1'));
  ok('deposited 1 ETH');

  // --- recipient guards
  assert.throws(() => checkRecipient('0x' + '00'.repeat(20), vault), /zero address/);
  assert.throws(() => checkRecipient(vault, vault), /vault itself/);
  assert.throws(() => checkRecipient('0x1234', vault), /40 hex/);
  const to = checkRecipient(alice, vault);
  ok('recipient guards refuse zero address and the vault itself');

  // --- digest cross-check: a wrong chain id gives a local digest the vault does not compute
  {
    const kit = await openKit(sealed.text, PW);
    await assert.rejects(
      prepareAction({ url: URL, chainId: 1, kit, key, kind: 0, fields: { to, amount: ETH('0.4') } }),
      DigestMismatchError,
    );
    assert.equal(await isLeafUsed(URL, vault, 0), false);
  }
  ok('refuses to sign when the local digest differs from vault.digest()');

  // --- withdraw 0.4 ETH (leaf 0)
  const aliceBefore = await getBalance(URL, alice);
  let r = await execute(dev, sealed, 0, { to, amount: ETH('0.4') });
  sealed = r.sealed;
  assert.equal(r.p.leaf, 0);
  assert.equal(await getBalance(URL, vault), ETH('0.6'));
  assert.equal(await getBalance(URL, alice) - aliceBefore, ETH('0.4'));
  assert.deepEqual((await openKit(sealed.text, PW)).revealed, [0]);
  ok(`withdrew 0.4 ETH with leaf 0; vault balance ${formatUnits(await getBalance(URL, vault))} ETH`);

  // --- second withdrawal: the first attempt is signed and saved but never lands (lost tx);
  //     re-sending the same action reuses leaf 1 for the same digest only.
  {
    const kit = await openKit(sealed.text, PW);
    const lost = await prepareAction({ url: URL, chainId: CHAIN_ID, kit, key, kind: 0, fields: { to, amount: ETH('0.1') } });
    assert.equal(lost.leaf, 1);
    sealed = { ...sealed, text: await sealKit(lost.kitAfter, PW) };
  }
  r = await execute(dev, sealed, 0, { to, amount: ETH('0.1') });
  sealed = r.sealed;
  assert.equal(r.p.leaf, 1);
  assert.equal(r.p.retry, true);
  assert.equal(await getBalance(URL, vault), ETH('0.5'));
  ok('second withdrawal uses leaf 1 (re-send of the same digest after a lost tx)');

  // --- rotate key (leaf 2) to a fresh seed
  const seed2 = newSeed();
  const key2 = derive(seed2);
  assert.equal(await isKeyUsed(URL, vault, key2.pubSeed, key2.root), false);
  const newKitText = await sealKit(freshKit(CHAIN_ID, vault, seed2), PW); // saved before broadcast
  r = await execute(dev, sealed, 2, { newPubSeed: key2.pubSeed, newRoot: key2.root });
  assert.equal(r.p.leaf, 2);
  const st1 = await readVault(URL, vault);
  assert.equal(bytesToHex(st1.root), bytesToHex(key2.root));
  assert.equal(st1.epoch, 1n);
  await assert.rejects(
    prepareAction({ url: URL, chainId: CHAIN_ID, kit: await openKit(r.sealed.text, PW), key, kind: 0, fields: { to, amount: 1n } }),
    KeyMismatchError,
  );
  const oldKit = await openKit(r.sealed.text, PW);
  const newKit = await openKit(newKitText, PW);
  oldKit.nextLeaf = newKit.nextLeaf = 0; // even at the same leaf the names differ by key id
  assert.notEqual(kitFilename(oldKit, key), kitFilename(newKit, key2));
  sealed = { key: key2, text: newKitText };
  ok('rotated with leaf 2; old kit is retired (refused), epoch 1; kit file names differ by key id');

  // --- the new key starts again at leaf 0
  r = await execute(dev, sealed, 0, { to, amount: ETH('0.05') });
  sealed = r.sealed;
  assert.equal(r.p.leaf, 0);
  assert.equal(await getBalance(URL, vault), ETH('0.45'));
  ok('withdrew 0.05 ETH with the new key, leaf 0');

  // --- stale kit (spec section 5): K1 = kit after leaf 0. K2 reveals leaf 1 but its tx never lands;
  //     K3, K4 land leaves 2 and 3. Opening K1 again must pick a leaf above 3, never the unused gap 1.
  {
    const k1Text = sealed.text;
    const lost = await prepareAction({ url: URL, chainId: CHAIN_ID, kit: await openKit(sealed.text, PW), key: key2, kind: 0, fields: { to, amount: ETH('0.01') } });
    assert.equal(lost.leaf, 1); // signature revealed, never broadcast
    sealed = { ...sealed, text: await sealKit(lost.kitAfter, PW) };
    r = await execute(dev, sealed, 0, { to, amount: ETH('0.02') });
    sealed = r.sealed;
    assert.equal(r.p.leaf, 2);
    r = await execute(dev, sealed, 0, { to, amount: ETH('0.03') });
    sealed = r.sealed;
    assert.equal(r.p.leaf, 3);
    const st = await readVault(URL, vault);
    assert.equal(st.highestUsed, 3);
    assert.equal(await isLeafUsed(URL, vault, 1), false); // the gap an older kit could have filled
    const k1 = await openKit(k1Text, PW);
    assert.ok(st.highestUsed >= k1.nextLeaf, 'the app warns: this is not your newest kit file');
    r = await execute(dev, { key: key2, text: k1Text }, 0, { to, amount: ETH('0.04') });
    assert.ok(r.p.leaf > st.highestUsed, `stale kit picked leaf ${r.p.leaf}`);
    assert.equal(r.p.leaf, 4);
    assert.equal(r.p.retry, false);
    sealed = r.sealed;
    assert.equal(await getBalance(URL, vault), ETH('0.36'));
  }
  ok('stale kit (next leaf 1) after leaves 2 and 3 landed signs with leaf 4, not the unused gap leaf 1');

  // --- migrate everything to a new vault (fresh seed)
  const seed3 = newSeed();
  const key3 = derive(seed3);
  const vault2 = await predictVault(URL, NET, key3.pubSeed, key3.root);
  await sealKit(freshKit(CHAIN_ID, vault2, seed3), PW); // new kit saved before anything is sent
  await send({ from: dev, to: factory, data: encodeCreate(key3.pubSeed, key3.root) });
  assert.ok(await hasCode(URL, vault2));
  r = await execute(dev, sealed, 3, { newVault: vault2, tokens: [] });
  assert.equal(r.p.leaf, 5);
  assert.equal(await getBalance(URL, vault), 0n);
  assert.equal(await getBalance(URL, vault2), ETH('0.36'));
  ok(`migrated 0.36 ETH to new vault ${vault2}`);

  console.log(`\nPASS ${step} checks`);
}

main().catch((e) => {
  console.error('\nFAIL', e);
  process.exit(1);
});
