import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { renderAll, LABEL, START, END } from '../../scripts/render-proof.mjs';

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
  const actions = readFileSync(new URL('../../gas/actions.txt', import.meta.url), 'utf8').trim().split('\n').map((l) => l.split(' ')[1]);
  assert.deepEqual(PROOF.gas.map((g) => g.gas), actions);
  assert.equal(PROOF.label, LABEL);
});

test('undeployed testnets are labelled not deployed and the contracts carry the testnet label', () => {
  const p = new URL('../../../README.md', import.meta.url);
  const text = norm(readFileSync(p, 'utf8'));
  const region = text.slice(text.indexOf(START), text.indexOf(END));
  assert.match(region, /Experimental \u00b7 not audited \u00b7 testnet only/);
  assert.match(region, /Local reference deployment \(anvil, deterministic\)/);
  for (const id of [46630, 84532]) {
    if (!readdirSync(new URL('../../deployments/', import.meta.url)).includes(`${id}.json`)) {
      assert.match(region, new RegExp(`chain ID ${id}\\)\n\nNot deployed yet`));
    }
  }
});

test('docs make no token, price, presale or mainnet-deployment claims', () => {
  const docs = [new URL('../../../README.md', import.meta.url), new URL('../../README.md', import.meta.url), new URL('../ui/docs.js', import.meta.url)];
  for (const u of docs) {
    const t = readFileSync(u, 'utf8');
    const chainPart = u.pathname.endsWith('/README.md') && !u.pathname.includes('/chain/') ? t.slice(t.indexOf('QVAULT Chain (testnet)')) : t;
    assert.doesNotMatch(chainPart, /x402|airdrop|\bAPY\b|price target/i, u.pathname);
  }
});
