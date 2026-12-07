// End-to-end flow for the stage-3 roles of VexV2 (daily key, agents, sentinel) against a local anvil (chain 31337)
// with the contracts from deployments/31337.json. Drives the app's own libraries (roles-v2, vault-v2, abi, kit,
// mldsa, wots, rpc) as the UI does; no browser.
//
//   anvil &                                   # fresh chain, default accounts
//   forge clean && forge build
//   DEPLOYER_KEY=<anvil account 0 key> forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
//   node app/e2e/flow-v3.mjs
//
// Role wallets are anvil's unlocked dev accounts (ordinary ECDSA wallets). Every role transaction is prepared with
// prepareRoleTx and re-checked with recheck() right before it is sent; every refusal is checked twice: the app
// refuses before sending, and the vault refuses the same transaction (eth_call). Every transaction's gasUsed is
// printed and must be under 16,777,216.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CHAINS } from '../config.js';
import { rpc } from '../lib/rpc.js';
import { deriveKey } from '../lib/wots.js';
import { keygen, keyHash, signAction as mlSign } from '../lib/mldsa.js';
import {
  encodeCreateV2, encodeFinalizeRecovery, encodeParamsV2, encodeExecuteV2, encodeDailySpend, encodeAgentSpend,
  encodeFreeze, actionDigestV2, KIND_V2,
} from '../lib/abi.js';
import { sealKit, openKit } from '../lib/kit.js';
import { validateKit, freshMainKit, freshRecoveryKit, newSeed } from '../lib/signer.js';
import { parseUnits } from '../lib/units.js';
import { simulate, getBalance, hasCode, call, KeyMismatchError } from '../lib/vault.js';
import {
  readVaultV2, prepareActionV2, prepareRecovery, prepareRegistration, predictVaultV2, TX_GAS_CAP, RECOVERY_DELAY,
} from '../lib/vault-v2.js';
import { readRolesV2, readRoleSummary, prepareRoleTx, RoleTxError, PolicyError, ETH, DAY, ROLE_NOTICE } from '../lib/roles-v2.js';
import { rolesActiveText } from '../lib/roles-view.js';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';

const CHAIN_ID = Number(process.env.E2E_CHAIN || 31337); // E2E_CHAIN + E2E_RPC: run against an anvil fork of a deployed chain
const NET = { ...CHAINS[CHAIN_ID], chainId: CHAIN_ID, rpc: process.env.E2E_RPC || CHAINS[CHAIN_ID].rpc };
const { rpc: URL, factoryV2, mlDsaVerifier } = NET;
const PW = 'e2e v3 correct horse battery';
const E = (s) => parseUnits(s, 18);
const NO_GUARDIANS = [ETH, ETH, ETH];
const hex = (n) => '0x' + BigInt(n).toString(16);
const dummy = (i) => '0x' + (0xa000 + i).toString(16).padStart(40, '0'); // agents that never send (eth_call only)
let step = 0;
const ok = (msg) => console.log(`  ok ${++step} - ${msg}`);
const gasLog = [];
let vault;

async function receipt(hash) {
  for (let i = 0; i < 300; i++) {
    const r = await rpc(URL, 'eth_getTransactionReceipt', [hash]);
    if (r) return r;
    await new Promise((res) => setTimeout(res, 100));
  }
  throw new Error(`no receipt for ${hash}`);
}

/** Send, wait, print gasUsed and assert it is under the per-transaction cap. */
async function send(label, tx) {
  const r = await receipt(await rpc(URL, 'eth_sendTransaction', [tx]));
  const gas = BigInt(r.gasUsed);
  gasLog.push([label, gas]);
  console.log(`     gasUsed ${gas.toString().padStart(9)}  ${label}`);
  assert.ok(gas < TX_GAS_CAP, `${label}: gasUsed ${gas} >= ${TX_GAS_CAP}`);
  assert.equal(r.status, '0x1', `${label}: status ${r.status}`);
  return r;
}

const warp = async (sec) => { await rpc(URL, 'evm_increaseTime', [Number(sec)]); await rpc(URL, 'evm_mine', []); };
const chainNow = async () => (await readRolesV2(URL, vault)).time;

/** Same order as the UI: open + validate kit -> prepareActionV2 (all checks, sign) -> simulate -> send. */
async function mainAction(from, sealed, kind, fields, label) {
  const kit = validateKit(await openKit(sealed, PW), { chainId: CHAIN_ID, version: 2, role: 'main' });
  const p = await prepareActionV2({ url: URL, chainId: CHAIN_ID, kit, kind, fields });
  const tx = { from, to: kit.vault, data: p.calldata };
  await simulate(URL, tx);
  await send(label, tx);
  return p;
}

/** The app refuses a main-key action before signing (PolicyError `code`); `why` names the case in a failure. */
async function mainRefused(sealed, kind, fields, code, why = '') {
  const kit = await openKit(sealed, PW);
  await assert.rejects(prepareActionV2({ url: URL, chainId: CHAIN_ID, kit, kind, fields }), (e) => {
    assert.ok(e instanceof PolicyError, `${why ? `${why}: ` : ''}${e && e.name}: ${e && e.message}`);
    assert.equal(e.code, code, `${why ? `${why}: ` : ''}${e.message}`);
    return true;
  });
}

/** execute calldata signed directly with `K` (bypassing the app's checks), to show what the vault itself does. */
async function rawExecute(K, kind, fields) {
  const st = await readVaultV2(URL, vault);
  const params = encodeParamsV2(kind, fields);
  const sig = mlSign(K.sk, actionDigestV2({ chainId: CHAIN_ID, vault, nonce: st.nonce, kind, params }));
  return encodeExecuteV2(kind, params, K.pk, sig);
}

/** Role transaction as the UI sends it: prepare (checks) -> recheck() right before sending -> simulate -> send. */
async function roleSend(label, args) {
  const p = await prepareRoleTx({ rpc: URL, vault, ...args });
  const fresh = await p.recheck();
  assert.equal(fresh.calldata, p.calldata);
  await simulate(URL, fresh.tx);
  const receipt = await send(label, fresh.tx);
  return { ...fresh, receipt };
}

const bytesHex = (b) => '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const word = (a) => '0x' + a.slice(2).toLowerCase().padStart(64, '0');

/** The vault's spend event in `receipt`: topic1 = the role address; data = token, to, amount. */
function assertSpentEvent(receipt, sig, role, token, to, amount) {
  const topic0 = bytesHex(keccak_256(new TextEncoder().encode(sig)));
  const logs = receipt.logs.filter((l) => l.address.toLowerCase() === vault.toLowerCase() && l.topics[0] === topic0);
  assert.equal(logs.length, 1, `${sig}: one event`);
  assert.deepEqual(logs[0].topics, [topic0, word(role)]);
  assert.equal(logs[0].data, word(token) + word(to).slice(2) + amount.toString(16).padStart(64, '0'));
}

const roleData = ({ role, token, to, amount }) => (role === 'daily' ? encodeDailySpend({ token, to, amount })
  : role === 'agent' ? encodeAgentSpend({ token, to, amount }) : encodeFreeze());

/** The app refuses (RoleTxError `code`) AND the vault refuses the same transaction (`onchain`, default = code). */
async function roleRefused(args, code, onchain = code) {
  await assert.rejects(prepareRoleTx({ rpc: URL, vault, ...args }), (e) => {
    assert.ok(e instanceof RoleTxError, `${e && e.name}: ${e && e.message}`);
    assert.equal(e.code, code, e.message);
    return true;
  });
  await assert.rejects(simulate(URL, { from: args.from, to: vault, data: roleData(args) }), new RegExp(onchain));
}

const erc20Balance = async (token, who) => BigInt(await call(URL, token, '0x70a08231' + who.slice(2).toLowerCase().padStart(64, '0')));

async function main() {
  // --- preflight
  assert.equal(Number(await rpc(URL, 'eth_chainId', [])), CHAIN_ID, `anvil must run on ${CHAIN_ID}`);
  const dep = JSON.parse(readFileSync(new globalThis.URL(`../../deployments/${CHAIN_ID}.json`, import.meta.url), 'utf8'));
  assert.equal(factoryV2.toLowerCase(), dep.factoryV2.toLowerCase(), `config.js factoryV2 must match deployments/${CHAIN_ID}.json`);
  for (const a of [factoryV2, mlDsaVerifier]) assert.ok(await hasCode(URL, a), `${a} not deployed: run script/Deploy.s.sol first`);
  const accts = (await rpc(URL, 'eth_accounts', [])).map((a) => a.toLowerCase());
  const [dev, alice, dailyAcct, agentA, sentinel, bob, carol, agentB] = accts;
  assert.match(ROLE_NOTICE.all, /not post-quantum/);
  ok('anvil up; role wallets are ordinary dev accounts (the app says so: not post-quantum, capped, revocable)');

  // --- vault with main key K1 (ML-DSA-65) and recovery key R (WOTS+), 2 ETH and 1000 test tokens
  const k1Seed = newSeed();
  const K1 = keygen(k1Seed);
  const rSeed = newSeed();
  const R = deriveKey(rSeed);
  const K2seed = newSeed();
  const K2 = keygen(K2seed);
  const reg = await prepareRegistration(URL, mlDsaVerifier, K1.pk);
  if (reg) await send('register main key K1', { from: dev, ...reg });
  const args = { mainKeyHash: keyHash(K1.pk), recPubSeed: R.pubSeed, recRoot: R.root, guardians: NO_GUARDIANS };
  vault = (await predictVaultV2(URL, NET, args)).toLowerCase();
  let mainText = await sealKit(freshMainKit(CHAIN_ID, vault, k1Seed), PW);
  let recText = await sealKit(freshRecoveryKit(CHAIN_ID, vault, rSeed), PW);
  await send('factoryV2.create', { from: dev, to: factoryV2, data: encodeCreateV2(args) });
  await send('deposit 2 ETH', { from: dev, to: vault, value: hex(E('2')) });
  const art = JSON.parse(readFileSync(new globalThis.URL('../../out/MockERC20.sol/MockERC20.json', import.meta.url), 'utf8'));
  const TOK = (await send('deploy test token (MockERC20)', { from: dev, data: art.bytecode.object })).contractAddress.toLowerCase();
  await send('mint 1000 TOK to the vault', { from: dev, to: TOK, data: '0x40c10f19' + vault.slice(2).padStart(64, '0') + E('1000').toString(16).padStart(64, '0') });
  ok(`vault ${vault} holds 2 ETH and 1000 TOK (${TOK})`);

  // ================================================================= daily key
  for (const [f, why] of [
    [{ key: dailyAcct, tokens: [ETH], limits: [0n] }, 'zero limit'],
    [{ key: dailyAcct, tokens: [ETH, ETH], limits: [1n, 2n] }, 'duplicate token'],
    [{ key: vault, tokens: [ETH], limits: [1n] }, 'vault as key'],
    [{ key: ETH, tokens: [ETH], limits: [1n] }, 'disable with tokens'],
  ]) await mainRefused(mainText, KIND_V2.SetDailyKey, f, 'BadPolicy', why);
  await mainAction(dev, mainText, KIND_V2.SetDailyKey, { key: dailyAcct, tokens: [ETH], limits: [E('0.1')] }, 'execute SetDailyKey (ETH 0.1/day)');
  let r = await readRolesV2(URL, vault);
  assert.equal(r.daily.key, dailyAcct);
  assert.deepEqual(r.daily.tokens, [{ token: ETH, limit: E('0.1'), spent: 0n, remaining: E('0.1') }]);
  ok('bad daily policies refused before signing (zero limit, duplicate, vault as key); daily key set: ETH 0.1/day');

  const day = (over) => ({ role: 'daily', from: dailyAcct, token: ETH, to: bob, ...over });
  await roleRefused(day({ from: alice, amount: E('0.01') }), 'NotDailyKey');
  const bob0 = await getBalance(URL, bob);
  const d1 = await roleSend('dailySpend 0.06 ETH', day({ amount: E('0.06') }));
  assertSpentEvent(d1.receipt, 'DailySpent(address,address,address,uint256)', dailyAcct, ETH, bob, E('0.06'));
  await roleSend('dailySpend 0.04 ETH', day({ amount: E('0.04') }));
  assert.equal(await getBalance(URL, bob) - bob0, E('0.1'));
  r = await readRolesV2(URL, vault);
  assert.equal(r.daily.tokens[0].remaining, 0n);
  await roleRefused(day({ amount: E('0.01') }), 'OverLimit', 'OverLimit: over today\'s limit, 0 left');
  ok('wrong wallet refused; daily key spent 0.06 + 0.04; 0.01 more refused (app and vault: OverLimit, 0 left)');

  const d0 = r.day;
  await warp(DAY);
  r = await readRolesV2(URL, vault);
  assert.equal(r.day, d0 + 1n);
  assert.equal(r.daily.tokens[0].remaining, E('0.1'));
  const stale = await prepareRoleTx({ rpc: URL, vault, ...day({ amount: E('0.05') }) }); // prepared, not sent yet
  await roleSend('dailySpend 0.06 ETH (next day)', day({ amount: E('0.06') }));
  await assert.rejects(stale.recheck(), (e) => e instanceof RoleTxError && e.code === 'OverLimit' && e.remaining === E('0.04'));
  await roleSend('dailySpend 0.03 ETH', day({ amount: E('0.03') }));
  ok('after a day (chain time) the limit is fresh; a prepared 0.05 went stale after another spend: recheck() refused it');

  await mainAction(dev, mainText, KIND_V2.SetDailyKey, { key: dailyAcct, tokens: [ETH], limits: [E('0.05')] }, 'execute SetDailyKey (same key, lowered to 0.05)');
  r = await readRolesV2(URL, vault);
  assert.deepEqual(r.daily.tokens, [{ token: ETH, limit: E('0.05'), spent: E('0.09'), remaining: 0n }]);
  await roleRefused(day({ amount: E('0.01') }), 'OverLimit');
  ok('limit lowered to 0.05 below today\'s spent 0.09 (same key keeps it): remaining shows 0, a spend is refused');

  // ================================================================= agents
  const t = await chainNow();
  const agentPol = (over) => ({ agent: agentA, token: TOK, recipients: [bob], dailyLimit: E('100'), expiry: t + 7n * DAY, ...over });
  for (const f of [
    agentPol({ expiry: t - 1n }), agentPol({ recipients: [] }), agentPol({ recipients: [ETH] }), agentPol({ recipients: [vault] }),
    agentPol({ recipients: [bob, bob] }), agentPol({ recipients: Array.from({ length: 9 }, (_, i) => dummy(100 + i)) }),
    agentPol({ dailyLimit: 0n }), agentPol({ agent: vault }),
  ]) await mainRefused(mainText, KIND_V2.SetAgent, f, 'BadPolicy');
  await mainAction(dev, mainText, KIND_V2.SetAgent, agentPol(), 'execute SetAgent A (TOK, [bob], 100/day, 7 d)');
  ok('bad agent policies refused before signing (expiry vs chain time, recipients 0/9/zero/vault/duplicate, zero limit, vault)');

  const ag = (over) => ({ role: 'agent', from: agentA, token: TOK, to: bob, ...over });
  const a1 = await roleSend('agentSpend 40 TOK -> bob', ag({ amount: E('40') }));
  assertSpentEvent(a1.receipt, 'AgentSpent(address,address,address,uint256)', agentA, TOK, bob, E('40'));
  assert.equal(await erc20Balance(TOK, bob), E('40'));
  await roleRefused(ag({ to: carol, amount: E('1') }), 'RecipientNotAllowed');
  await roleRefused(ag({ token: ETH, amount: E('1') }), 'WrongToken');
  await roleRefused(ag({ amount: E('61') }), 'OverLimit', 'OverLimit: over today\'s limit, 60000000000000000000 left');
  await roleRefused(ag({ from: dailyAcct, amount: E('1') }), 'NotAgent');
  await roleRefused(ag({ to: vault, amount: E('1') }), 'BadRecipient');
  r = await readRolesV2(URL, vault);
  assert.equal(r.agents[0].spent, E('40'));
  assert.equal(r.agents[0].remaining, E('60'));
  ok('agent A spent 40 TOK to bob; unlisted recipient, other token, over limit, other wallet, the vault: all refused (app and vault)');

  await mainAction(dev, mainText, KIND_V2.SetAgent, { agent: agentB, token: ETH, recipients: [bob], dailyLimit: E('0.05'), expiry: t + 30n * DAY }, 'execute SetAgent B (ETH, [bob], 0.05/day, 30 d)');
  await mainAction(dev, mainText, KIND_V2.SetAgent, { agent: dummy(1), token: ETH, recipients: [bob], dailyLimit: E('1'), expiry: (await chainNow()) + 3600n }, 'execute SetAgent D1 (expires in 1 h)');
  for (let i = 2; i <= 6; i++) {
    await mainAction(dev, mainText, KIND_V2.SetAgent, { agent: dummy(i), token: ETH, recipients: [bob], dailyLimit: E('1'), expiry: t + 30n * DAY }, `execute SetAgent D${i}`);
  }
  assert.equal((await readRolesV2(URL, vault)).agents.length, 8);
  const ninth = { agent: dummy(9), token: ETH, recipients: [bob], dailyLimit: E('1'), expiry: t + 30n * DAY };
  await mainRefused(mainText, KIND_V2.SetAgent, ninth, 'TooManyAgents');
  await assert.rejects(simulate(URL, { from: dev, to: vault, data: await rawExecute(K1, KIND_V2.SetAgent, ninth) }), /TooManyAgents/);
  {
    const kit = await openKit(mainText, PW);
    const p = await prepareActionV2({ url: URL, chainId: CHAIN_ID, kit, kind: KIND_V2.SetAgent, fields: agentPol({ dailyLimit: E('120') }) });
    await simulate(URL, { from: dev, to: vault, data: p.calldata }); // replacing an existing agent is fine at 8
  }
  ok('8 agents set; a 9th is refused by the app before signing and by the vault (TooManyAgents); replacing one is allowed');

  await warp(2 * 3600);
  r = await readRolesV2(URL, vault);
  assert.equal(r.agents.find((a) => a.agent === dummy(1)).expired, true);
  assert.equal(r.agents.find((a) => a.agent === agentA).expired, false);
  await roleRefused({ role: 'agent', from: dummy(1), token: ETH, to: bob, amount: 1n }, 'AgentExpired');
  ok('agent D1 expired by chain time: shown as expired, its spend refused (app and vault: AgentExpired)');

  await mainAction(dev, mainText, KIND_V2.RevokeAgent, { agent: agentA }, 'execute RevokeAgent A');
  r = await readRolesV2(URL, vault);
  assert.equal(r.agents.length, 7);
  assert.ok(!r.agents.some((a) => a.agent === agentA));
  await roleRefused(ag({ amount: E('1') }), 'NotAgent');
  await mainRefused(mainText, KIND_V2.RevokeAgent, { agent: agentA }, 'NotAgent');
  ok('agent A revoked: its spend is refused (NotAgent); revoking it again is refused before signing');

  // ================================================================= sentinel, freeze, recovery while frozen
  await mainRefused(mainText, KIND_V2.Unfreeze, {}, 'NotFrozen');
  await mainAction(dev, mainText, KIND_V2.SetSentinel, { sentinel }, 'execute SetSentinel');
  await roleRefused({ role: 'sentinel', from: alice }, 'NotSentinel');
  await roleSend('sentinel freeze()', { role: 'sentinel', from: sentinel });
  r = await readRolesV2(URL, vault);
  assert.equal(r.frozen, true);
  const again = await prepareRoleTx({ rpc: URL, vault, role: 'sentinel', from: sentinel });
  assert.equal(again.alreadyFrozen, true);
  await simulate(URL, again.tx); // idempotent
  ok('sentinel set; another wallet cannot freeze; the sentinel froze the vault (freezing again is harmless)');

  await mainRefused(mainText, KIND_V2.TransferETH, { to: alice, amount: E('0.1') }, 'Frozen');
  await assert.rejects(simulate(URL, { from: dev, to: vault, data: await rawExecute(K1, KIND_V2.TransferETH, { to: alice, amount: E('0.1') }) }), /Frozen/);
  await mainRefused(mainText, KIND_V2.Migrate, { newVault: alice, tokens: [] }, 'Frozen');
  await roleRefused(day({ amount: 1n }), 'Frozen');
  await roleRefused({ role: 'agent', from: agentB, token: ETH, to: bob, amount: 1n }, 'Frozen');
  ok('while frozen: main-key withdraw and Migrate, daily key and agent B are all refused (app and vault: Frozen)');

  // the main key is "lost": the recovery key proposes K2, 48 h later anyone finalizes, the vault is still frozen
  const rolesBefore = await readRoleSummary(URL, vault);
  assert.equal(rolesActiveText(rolesBefore), 'daily key / 7 agents / sentinel');
  const reg2 = await prepareRegistration(URL, mlDsaVerifier, K2.pk);
  if (reg2) await send('register next main key K2', { from: dev, ...reg2 });
  const k2Text = await sealKit(freshMainKit(CHAIN_ID, vault, K2seed), PW);
  {
    const kit = validateKit(await openKit(recText, PW), { chainId: CHAIN_ID, version: 2, role: 'recovery' });
    const p = await prepareRecovery({ url: URL, chainId: CHAIN_ID, kit, key: R, newMainKeyHash: keyHash(K2.pk) });
    recText = await sealKit(p.kitAfter, PW); // saved BEFORE broadcast
    const tx = { from: alice, to: vault, data: p.calldata };
    await simulate(URL, tx);
    await send('proposeRecovery K2 while frozen', tx);
  }
  await warp(RECOVERY_DELAY);
  await send('finalizeRecovery while frozen', { from: alice, to: vault, data: encodeFinalizeRecovery() });
  assert.equal((await readVaultV2(URL, vault)).mainKeyHash, keyHash(K2.pk));
  assert.equal((await readRolesV2(URL, vault)).frozen, true);
  assert.deepEqual(await readRoleSummary(URL, vault), rolesBefore, 'finalizeRecovery keeps the daily key, agents and sentinel');
  await assert.rejects(
    prepareActionV2({ url: URL, chainId: CHAIN_ID, kit: await openKit(mainText, PW), kind: KIND_V2.Unfreeze, fields: {} }),
    KeyMismatchError,
  );
  mainText = k2Text;
  ok('recovery proposed and finalized after 48 h while frozen; K2 is the main key; the old K1 kit is refused; daily key, agents and sentinel unchanged');

  await mainAction(dev, mainText, KIND_V2.Unfreeze, {}, 'execute Unfreeze (K2)');
  assert.equal((await readRolesV2(URL, vault)).frozen, false);
  const alice0 = await getBalance(URL, alice);
  await mainAction(dev, mainText, KIND_V2.TransferETH, { to: alice, amount: E('0.1') }, 'execute TransferETH 0.1 (K2)');
  assert.equal(await getBalance(URL, alice) - alice0, E('0.1'));
  await roleSend('agentSpend 0.02 ETH (agent B, after unfreeze)', { role: 'agent', from: agentB, token: ETH, to: bob, amount: E('0.02') });
  await roleSend('dailySpend 0.05 ETH (new day, after unfreeze)', day({ amount: E('0.05') }));
  ok('K2 unfroze the vault; main-key withdraw, agent B and the daily key work again');

  console.log('\n  gasUsed per transaction (cap 16,777,216):');
  for (const [label, gas] of gasLog) console.log(`    ${gas.toString().padStart(9)}  ${label}`);
  console.log(`\nPASS ${step} checks, ${gasLog.length} transactions, max gasUsed ${gasLog.reduce((m, [, g]) => (g > m ? g : m), 0n)}`);
}

main().catch((e) => {
  console.error('\nFAIL', e);
  process.exit(1);
});
