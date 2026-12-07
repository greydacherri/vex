import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { renderAll, START, END, assertCleanGasText } from '../../scripts/render-proof.mjs';

const norm = (s) => s.replace(/\r\n/g, '\n');

test('rendered proof regions and app/proof.js match deployments/*.json and gas/*.txt', () => {
  for (const [href, want] of renderAll()) {
    assert.equal(norm(readFileSync(new URL(href), 'utf8')), want, `${href} is stale: run node chain/scripts/render-proof.mjs`);
  }
});

test('every deployment file and gas figure appears in the rendered docs', async () => {
  const { PROOF } = await import('../proof.js');
  const dir = new URL('../../deployments/', import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.json'))) {
    const d = JSON.parse(readFileSync(new URL(f, dir), 'utf8'));
    const n = PROOF.networks.find((x) => x.chainId === d.chainId);
    assert.ok(n && n.deployed, `chain ${d.chainId} shown as deployed`);
    assert.equal(n.factory, d.factory);
    assert.equal(n.verifierCodeHash, d.verifierCodeHash);
  }
  const adir = new URL('../../gas/actions/', import.meta.url);
  const kv = Object.fromEntries(readdirSync(adir).flatMap((f) => readFileSync(new URL(f, adir), 'utf8').trim().split('\n').map((l) => l.split(' '))));
  assert.deepEqual(PROOF.gas.map((g) => [g.exec, g.tx]), [
    'factory_create', 'execute_TransferETH', 'execute_TransferERC20', 'execute_RotateKey', 'execute_Migrate_ETH_and_1_token',
  ].map((k) => [kv[`${k}_exec`], kv[`${k}_tx`]]));
  assert.deepEqual(PROOF.gasV2.map((g) => [g.exec, g.tx]), [
    'register', 'create', 'TransferETH', 'TransferERC20', 'RotateMain', 'Migrate_ETH_and_2_tokens', 'SetRecovery', 'SetGuardians',
    'CancelRecovery_pending', 'ProposeRecovery', 'ApproveRecovery_first', 'ApproveRecovery_second', 'FinalizeRecovery',
  ].map((k) => [kv[`v2_${k}_exec`], kv[`v2_${k}_tx`]]));
  assert.deepEqual(PROOF.gasV3.map((g) => [g.exec, g.tx]), [
    'SetDailyKey_replace_8_tokens', 'SetAgent_replace_8_recipients', 'RevokeAgent', 'SetSentinel', 'Unfreeze', 'Freeze',
    'DailySpend_ETH', 'DailySpend_ERC20', 'AgentSpend_ERC20',
  ].map((k) => [kv[`v2_${k}_exec`], kv[`v2_${k}_tx`]]));
  assert.equal(PROOF.gasV2[1].label, 'VexFactoryV2 create (new vault)');
  for (const u of [new URL('../../../README.md', import.meta.url), new URL('../../README.md', import.meta.url)]) {
    const t = norm(readFileSync(u, 'utf8'));
    const s2 = t.indexOf('**Stage 2 (V2: ML-DSA-65 main key)**');
    const s3 = t.indexOf('**Stage 3 (roles)**');
    assert.ok(s2 >= 0 && s3 > s2, `${u.pathname}: stage-2 and stage-3 gas headings in order`);
    assert.ok(t.indexOf('SetDailyKey (replace') > s3, `${u.pathname}: stage-3 rows under the stage-3 heading`);
    assert.ok(t.indexOf('`finalizeRecovery` (after 48 h)') < s3, `${u.pathname}: stage-2 rows above the stage-3 heading`);
  }
  assert.equal(PROOF.vendored.verifier.commit, '088fee22dcacfc788fbf79bcc1b62daf4f26a5cf');
});

test('undeployed testnets are labelled not deployed', () => {
  const p = new URL('../../../README.md', import.meta.url);
  const text = norm(readFileSync(p, 'utf8'));
  const region = text.slice(text.indexOf(START), text.indexOf(END));
  assert.match(region, /Local reference deployment \(anvil, deterministic\)/);
  for (const id of [46630, 84532]) {
    if (!readdirSync(new URL('../../deployments/', import.meta.url)).includes(`${id}.json`)) {
      assert.match(region, new RegExp(`chain ID ${id}\\)\n\nNot deployed yet`));
    }
  }
});

test('docs make no token, price, quantum-proof, audited or mainnet claims', () => {
  const docs = [new URL('../../../README.md', import.meta.url), new URL('../../README.md', import.meta.url), new URL('../ui/docs.js', import.meta.url)];
  for (const u of docs) {
    const t = readFileSync(u, 'utf8');
    const isRoot = u.pathname.endsWith('/README.md') && !u.pathname.includes('/chain/');
    const at = isRoot ? t.indexOf('Vex (testnet)') : 0;
    assert.ok(at >= 0, `${u.pathname}: anchor "Vex (testnet)" missing, the check would see nothing`);
    const chainPart = t.slice(at);
    assert.doesNotMatch(chainPart, /x402|airdrop|\bAPY\b|price target|quantum[- ]proof|(?<!not )(?<!un)\baudited\b/i, u.pathname);
    // A mainnet may only be named with its "not audited" label (Robinhood Chain, deployed unaudited on the owner's
    // decision, 2026-12-08).
    assert.doesNotMatch(chainPart.replace(/read-only mainnet RPCs|mainnet, not audited/g, ''), /mainnet/i, u.pathname);
    assert.doesNotMatch(chainPart.replace(/no presale|nothing to buy/gi, ''), /\bpresale\b/i, u.pathname);
  }
});

test('assertCleanGasText refuses ANSI escapes, log lines and machine paths with either slash', () => {
  assert.equal(assertCleanGasText('ok', '| f | 1 |'), '| f | 1 |');
  const drive = 'D' + ':';
  const esc = String.fromCharCode(27);
  const bs = String.fromCharCode(92); // backslash
  for (const bad of [`${esc}[0m`, `${drive}${bs}tmp${bs}x`, `${drive}/tmp/x`, '/home/x/', ' WARN x']) {
    assert.throws(() => assertCleanGasText('bad', bad), /leaked in/, JSON.stringify(bad));
  }
});
