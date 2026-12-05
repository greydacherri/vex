import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { CHAINS, SCAN_RPCS } from '../config.js';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('CSP is exactly default-src self; connect-src = config RPCs + scan RPCs + mempool.space; script-src self; base-uri/form-action none', () => {
  const m = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html);
  assert.ok(m, 'CSP meta present');
  const dirs = Object.fromEntries(m[1].split(';').map((d) => d.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
  assert.deepEqual(Object.keys(dirs), ['default-src', 'connect-src', 'script-src', 'base-uri', 'form-action']);
  assert.deepEqual(dirs['base-uri'], ["'none'"]);
  assert.deepEqual(dirs['form-action'], ["'none'"]);
  assert.deepEqual(dirs['default-src'], ["'self'"]);
  assert.deepEqual(dirs['script-src'], ["'self'"]);
  const want = [...Object.values(CHAINS).map((c) => c.rpc), ...SCAN_RPCS.map((r) => r.url), 'https://mempool.space'].sort();
  assert.deepEqual([...dirs['connect-src']].sort(), want);
});

test('no inline scripts or styles and no external resources in index.html', () => {
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/);
  assert.doesNotMatch(html, /<style|style="/);
  assert.doesNotMatch(html, /(src|href)="https?:/);
});

test('config factories match deployments/*.json', () => {
  const dir = new URL('../../deployments/', import.meta.url);
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.json'))) {
    const d = JSON.parse(readFileSync(new URL(f, dir), 'utf8'));
    assert.ok(CHAINS[d.chainId], `chain ${d.chainId} in config`);
    assert.equal(CHAINS[d.chainId].factory, d.factory, `factory for ${d.chainId}`);
    assert.equal(CHAINS[d.chainId].verifier, d.verifier, `verifier for ${d.chainId}`);
  }
  assert.equal(CHAINS[46630].factory, null);
  assert.equal(CHAINS[84532].factory, null);
  for (const c of Object.values(CHAINS)) assert.equal(!c.factory, !c.verifier, `${c.name}: factory and verifier set together`);
});
