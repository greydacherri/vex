// Daily key, agents and sentinel (lib/roles-v2.js) against a fake JSON-RPC vault (global fetch is replaced).
// The fake computes "today" from the pinned block's timestamp, as the contract does; Date.now is moved to a
// different day in some tests to prove the app never uses the browser clock.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { actionDigestV2, encodeDailySpend, encodeAgentSpend, encodeFreeze, KIND_V2 } from '../lib/abi.js';
import { freshMainKit, bytesToHex, hexToBytes } from '../lib/signer.js';
import { keygen, keyHash } from '../lib/mldsa.js';
import { decodeRevert } from '../lib/vault.js';
import { prepareActionV2 } from '../lib/vault-v2.js';
import {
  readRolesV2, prepareRoleTx, checkRoleTx, checkMainKeyPolicy, RoleTxError, PolicyError, ETH, DAY, EXPIRY_MARGIN,
  AGENT_SPEND_MARGIN, NotV2VaultError, secondsUntilReset, readFrozen,
} from '../lib/roles-v2.js';

const URL_ = 'http://fake.rpc';
const CHAIN = 31337;
const VAULT = '0x' + 'ab'.repeat(20);
const ML = '0x' + 'cd'.repeat(20);
const TOK = '0x' + '70'.repeat(20);
const TOK2 = '0x' + '71'.repeat(20);
const DK = '0x' + 'd1'.repeat(20); // daily key
const AG = '0x' + 'a1'.repeat(20); // agent (TOK, recipients BOB)
const AG2 = '0x' + 'a2'.repeat(20); // agent (ETH, expires soon)
const SENT = '0x' + '5e'.repeat(20);
const BOB = '0x' + 'b0'.repeat(20);
const CAROL = '0x' + 'c0'.repeat(20);
const STRANGER = '0x' + 'ee'.repeat(20);
const ZERO = '0x' + '00'.repeat(20);
const ZERO32 = '0x' + '00'.repeat(32);
const E = 10n ** 18n;

const mainKit = freshMainKit(CHAIN, VAULT, new Uint8Array(32).fill(1));
const MAIN_HASH = keyHash(keygen(new Uint8Array(32).fill(1)).pk);

const sel = (s) => bytesToHex(keccak_256(new TextEncoder().encode(s)).slice(0, 4));
const w = (v) => BigInt(v).toString(16).padStart(64, '0');
const lc = (a) => a.toLowerCase();
const addrArray = (list) => w(list.length) + list.map((a) => w(BigInt(a))).join('');

const T0 = 20_000n * DAY + 10n * 3600n; // chain time: 10:00 UTC on day 20000
let S; // fake chain state
let calls; // block tags of every eth_call
beforeEach(() => {
  calls = [];
  S = {
    time: T0, frozen: false, sentinel: SENT, nonce: 7n,
    dailyKey: DK, dailyTokens: [ETH, TOK], dailyLimit: { [ETH]: E / 10n, [lc(TOK)]: 50n * E },
    dailySpent: {}, // `${key}|${token}|${day}` -> amount
    agents: [AG, AG2],
    policy: {
      [lc(AG)]: { token: TOK, dailyLimit: 100n * E, expiry: T0 + 7n * DAY, recipients: [BOB] },
      [lc(AG2)]: { token: ETH, dailyLimit: E, expiry: T0 + 3600n, recipients: [BOB, CAROL] },
    },
    agentSpent: {}, // `${agent}|${token}|${day}` -> amount
    balance: { [ETH]: 10n * E, [lc(TOK)]: 1000n * E },
  };
});

const day = () => S.time / DAY;
const spend = (map, who, token, amount, d = day()) => { const k = `${lc(who)}|${lc(token)}|${d}`; map[k] = (map[k] ?? 0n) + amount; };
const spentOf = (map, who, token, d = day()) => map[`${lc(who)}|${lc(token)}|${d}`] ?? 0n;

function vaultCall(data) {
  const s = data.slice(0, 10);
  const arg = (i) => '0x' + data.slice(10 + 64 * i, 74 + 64 * i);
  const argAddr = (i) => '0x' + data.slice(10 + 64 * i + 24, 74 + 64 * i);
  const pol = (a) => S.policy[lc(a)];
  const table = {
    // roles
    [sel('frozen()')]: () => w(S.frozen ? 1 : 0),
    [sel('sentinel()')]: () => w(BigInt(S.sentinel)),
    [sel('dailyKey()')]: () => w(BigInt(S.dailyKey)),
    [sel('dailyTokens()')]: () => w(32) + addrArray(S.dailyTokens),
    [sel('dailyLimit(address)')]: () => w(S.dailyLimit[lc(argAddr(0))] ?? 0n),
    [sel('dailySpent(address)')]: () => w(spentOf(S.dailySpent, S.dailyKey, argAddr(0))),
    [sel('agents()')]: () => w(32) + addrArray(S.agents),
    [sel('agentPolicy(address)')]: () => {
      const p = pol(argAddr(0)) ?? { token: ZERO, dailyLimit: 0n, expiry: 0n, recipients: [] };
      return w(BigInt(p.token)) + w(p.dailyLimit) + w(p.expiry) + w(128) + addrArray(p.recipients);
    },
    [sel('agentSpent(address)')]: () => { const p = pol(argAddr(0)); return w(p ? spentOf(S.agentSpent, argAddr(0), p.token) : 0n); },
    // readVaultV2 (for prepareActionV2)
    [sel('nonce()')]: () => w(S.nonce),
    [sel('mainKeyHash()')]: () => MAIN_HASH.slice(2),
    [sel('recPubSeed()')]: () => w(1),
    [sel('recRoot()')]: () => w(2),
    [sel('recoveryEpoch()')]: () => w(0),
    [sel('recoveryNonce()')]: () => w(0),
    [sel('guardianEpoch()')]: () => w(0),
    [sel('mlDsaVerifier()')]: () => w(BigInt(ML)),
    [sel('recUsedBitmap(uint256)')]: () => w(0),
    [sel('guardians(uint256)')]: () => w(0),
    [sel('pending()')]: () => ZERO32.slice(2) + w(0) + w(0),
    [sel('digest(uint8,bytes)')]: () => {
      const kind = Number(BigInt(arg(0)));
      const len = Number(BigInt(arg(2)));
      const params = hexToBytes('0x' + data.slice(10 + 64 * 3, 10 + 64 * 3 + len * 2));
      return bytesToHex(actionDigestV2({ chainId: CHAIN, vault: VAULT, nonce: S.nonce, kind, params })).slice(2);
    },
  };
  const f = table[s];
  if (!f) throw new Error(`fake vault: unexpected call ${s}`);
  return '0x' + f();
}

globalThis.fetch = async (_url, req) => {
  const { id, method, params } = JSON.parse(req.body);
  let result;
  if (method === 'eth_blockNumber') result = '0x10';
  else if (method === 'eth_getBlockByNumber') {
    assert.equal(params[0], '0x10', 'block timestamp read at the pinned block');
    result = { number: '0x10', timestamp: '0x' + S.time.toString(16) };
  } else if (method === 'eth_getBalance') {
    assert.equal(lc(params[0]), lc(VAULT));
    calls.push(params[1]);
    result = '0x' + S.balance[ETH].toString(16);
  } else if (method === 'eth_call') {
    const { to, data } = params[0];
    calls.push(params[1]);
    if (lc(to) === lc(VAULT) && S.vaultCode === 'none') result = '0x'; // no contract at the address
    else if (lc(to) === lc(VAULT) && S.vaultCode === 'other') { // a contract without the role getters: reverts
      return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id, error: { code: 3, message: 'execution reverted', data: '0x' } }) };
    } else if (lc(to) === lc(VAULT)) result = vaultCall(data);
    else if (lc(to) === lc(TOK) && data.startsWith(sel('balanceOf(address)'))) result = '0x' + w(S.balance[lc(TOK)]);
    else if (lc(to) === lc(ML) && data.startsWith(sel('isRegistered(bytes32)'))) result = '0x' + w(1);
    else throw new Error(`fake rpc: unexpected eth_call to ${to}`);
  } else throw new Error(`fake rpc: unexpected ${method}`);
  return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id, result }) };
};

const realNow = Date.now;
afterEach(() => { Date.now = realNow; });
/** Browser clock `days` days away from chain time (the app must ignore it). */
const browserClock = (days) => { Date.now = () => Number(S.time + BigInt(days) * DAY) * 1000; };

const rejectsCode = (p, code, re) => assert.rejects(p, (e) => {
  assert.ok(e instanceof RoleTxError, `expected RoleTxError, got ${e && e.name}: ${e && e.message}`);
  assert.equal(e.code, code, e.message);
  if (re) assert.match(e.message, re);
  return true;
});
const daily = (over = {}) => ({ rpc: URL_, vault: VAULT, role: 'daily', from: DK, token: ETH, to: BOB, amount: E / 20n, ...over });
const agent = (over = {}) => ({ rpc: URL_, vault: VAULT, role: 'agent', from: AG, token: TOK, to: BOB, amount: 10n * E, ...over });

// ----------------------------------------------------------------- readRolesV2

test('readRolesV2: sentinel, frozen, daily limits, agents, chain time and day, all at one pinned block', async () => {
  spend(S.dailySpent, DK, ETH, E / 40n);
  spend(S.agentSpent, AG, TOK, 30n * E);
  const r = await readRolesV2(URL_, VAULT);
  assert.equal(r.block, '0x10');
  assert.ok(calls.length > 0 && calls.every((b) => b === '0x10'), `all reads pinned: ${calls}`);
  assert.equal(r.time, T0);
  assert.equal(r.day, T0 / DAY);
  assert.equal(r.resetsIn, DAY - (T0 % DAY));
  assert.equal(r.frozen, false);
  assert.equal(r.sentinel, lc(SENT));
  assert.equal(r.daily.key, lc(DK));
  assert.equal(r.daily.enabled, true);
  assert.deepEqual(r.daily.tokens, [
    { token: ETH, limit: E / 10n, spent: E / 40n, remaining: E / 10n - E / 40n },
    { token: lc(TOK), limit: 50n * E, spent: 0n, remaining: 50n * E },
  ]);
  assert.equal(r.agents.length, 2);
  assert.deepEqual(r.agents[0], {
    agent: lc(AG), token: lc(TOK), dailyLimit: 100n * E, expiry: T0 + 7n * DAY, recipients: [lc(BOB)],
    spent: 30n * E, remaining: 70n * E, expired: false, expiresIn: 7n * DAY,
  });
  assert.equal(r.agents[1].expired, false);
  assert.deepEqual(r.agents[1].recipients, [lc(BOB), lc(CAROL)]);
  S.sentinel = ZERO; S.dailyKey = ZERO; S.dailyTokens = []; S.agents = []; S.frozen = true;
  const off = await readRolesV2(URL_, VAULT, { block: '0x10' });
  assert.equal(off.sentinel, null);
  assert.equal(off.frozen, true);
  assert.deepEqual(off.daily, { key: null, enabled: false, tokens: [] });
  assert.deepEqual(off.agents, []);
});

test('readRolesV2: a limit lowered below today\'s spent amount shows remaining 0, never negative', async () => {
  spend(S.dailySpent, DK, ETH, E / 10n);
  S.dailyLimit[ETH] = E / 50n;
  spend(S.agentSpent, AG, TOK, 100n * E);
  S.policy[lc(AG)].dailyLimit = 40n * E;
  const r = await readRolesV2(URL_, VAULT);
  assert.equal(r.daily.tokens[0].spent, E / 10n);
  assert.equal(r.daily.tokens[0].remaining, 0n);
  assert.equal(r.agents[0].remaining, 0n);
  await rejectsCode(prepareRoleTx(daily({ amount: 1n })), 'OverLimit', /0 left/);
});

test('remaining-limit math across a day boundary uses chain time, not the browser clock', async () => {
  spend(S.dailySpent, DK, ETH, E / 10n); // today's ETH limit used up
  spend(S.agentSpent, AG, TOK, 100n * E);
  browserClock(+1); // the browser thinks it is already tomorrow: the app must still refuse
  let r = await readRolesV2(URL_, VAULT);
  assert.equal(r.day, T0 / DAY);
  assert.equal(r.daily.tokens[0].remaining, 0n);
  await rejectsCode(prepareRoleTx(daily({ amount: 1n })), 'OverLimit');
  await rejectsCode(prepareRoleTx(agent({ amount: 1n })), 'OverLimit');

  S.time = (T0 / DAY + 1n) * DAY + 5n; // the chain crossed midnight UTC
  browserClock(-1); // while the browser clock is a day behind
  r = await readRolesV2(URL_, VAULT);
  assert.equal(r.day, T0 / DAY + 1n);
  assert.equal(r.daily.tokens[0].spent, 0n);
  assert.equal(r.daily.tokens[0].remaining, E / 10n);
  const p = await prepareRoleTx(daily({ amount: E / 10n }));
  assert.equal(p.remainingAfter, 0n);
  await prepareRoleTx(agent({ amount: 100n * E }));
});

test('agent expiry uses chain time, not the browser clock', async () => {
  S.policy[lc(AG2)].expiry = S.time + 1n; // expires in 1 s of chain time
  browserClock(-30); // the browser clock is a month behind: it would say "not expired" for a long time
  let r = await readRolesV2(URL_, VAULT);
  assert.equal(r.agents[1].expired, false);
  S.time += 1n; // block.timestamp >= expiry: expired (the contract's rule)
  r = await readRolesV2(URL_, VAULT);
  assert.equal(r.agents[1].expired, true);
  assert.equal(r.agents[1].expiresIn, 0n);
  await rejectsCode(prepareRoleTx(agent({ from: AG2, token: ETH, amount: 1n })), 'AgentExpired', /expired/);
  // the browser clock past expiry does not matter while the chain is before it
  S.policy[lc(AG)].expiry = S.time + DAY;
  browserClock(+30);
  await prepareRoleTx(agent());
});

// ----------------------------------------------------------------- prepareRoleTx

test('prepareRoleTx builds dailySpend / agentSpend / freeze calldata for the right wallet', async () => {
  const d = await prepareRoleTx(daily());
  assert.equal(d.calldata, encodeDailySpend({ token: ETH, to: BOB, amount: E / 20n }));
  assert.deepEqual(d.tx, { from: lc(DK), to: lc(VAULT), data: d.calldata });
  assert.equal(d.remaining, E / 10n);
  assert.equal(d.remainingAfter, E / 20n);
  const dt = await prepareRoleTx(daily({ token: TOK, amount: 50n * E, from: DK.toUpperCase().replace('0X', '0x') }));
  assert.equal(dt.remainingAfter, 0n);
  const a = await prepareRoleTx(agent());
  assert.equal(a.calldata, encodeAgentSpend({ token: TOK, to: BOB, amount: 10n * E }));
  assert.equal(a.remainingAfter, 90n * E);
  const s = await prepareRoleTx({ rpc: URL_, vault: VAULT, role: 'sentinel', from: SENT });
  assert.equal(s.calldata, encodeFreeze());
  assert.equal(s.alreadyFrozen, false);
  S.frozen = true; // freezing a frozen vault is allowed (idempotent)
  assert.equal((await prepareRoleTx({ rpc: URL_, vault: VAULT, role: 'sentinel', from: SENT })).alreadyFrozen, true);
});

test('prepareRoleTx refuses the wrong wallet for every role', async () => {
  await rejectsCode(prepareRoleTx(daily({ from: STRANGER })), 'NotDailyKey', /not this vault's daily key/);
  await rejectsCode(prepareRoleTx(daily({ from: AG })), 'NotDailyKey');
  await rejectsCode(prepareRoleTx(agent({ from: DK })), 'NotAgent');
  await rejectsCode(prepareRoleTx({ rpc: URL_, vault: VAULT, role: 'sentinel', from: DK }), 'NotSentinel');
  S.dailyKey = ZERO; S.dailyTokens = [];
  await rejectsCode(prepareRoleTx(daily({ from: ZERO })), 'NotDailyKey', /no daily key/);
  S.sentinel = ZERO;
  await rejectsCode(prepareRoleTx({ rpc: URL_, vault: VAULT, role: 'sentinel', from: ZERO }), 'NotSentinel', /no sentinel/);
  await assert.rejects(prepareRoleTx({ ...daily(), role: 'guardian' }), TypeError);
});

test('prepareRoleTx refuses a frozen vault (daily and agent)', async () => {
  S.frozen = true;
  await rejectsCode(prepareRoleTx(daily()), 'Frozen', /frozen/);
  await rejectsCode(prepareRoleTx(agent()), 'Frozen');
});

test('prepareRoleTx refuses over-limit amounts with what is left today', async () => {
  spend(S.dailySpent, DK, ETH, E / 20n);
  await rejectsCode(prepareRoleTx(daily({ amount: E / 20n + 1n })), 'OverLimit', /left/);
  await assert.rejects(prepareRoleTx(daily({ amount: E / 20n + 1n })), (e) => e.remaining === E / 20n && e.limit === E / 10n);
  await prepareRoleTx(daily({ amount: E / 20n }));
  await rejectsCode(prepareRoleTx(agent({ amount: 100n * E + 1n })), 'OverLimit');
  await rejectsCode(prepareRoleTx(daily({ token: TOK2 })), 'NoLimit');
  await rejectsCode(prepareRoleTx(daily({ amount: 0n })), 'BadAmount');
  await rejectsCode(prepareRoleTx(agent({ amount: -1n })), 'BadAmount');
});

test('prepareRoleTx refuses zero, vault, malformed and unlisted recipients, and the wrong agent token', async () => {
  for (const to of [ZERO, VAULT, '0x1234', 'bob']) {
    await rejectsCode(prepareRoleTx(daily({ to })), 'BadRecipient');
    await rejectsCode(prepareRoleTx(agent({ to })), 'BadRecipient');
  }
  await rejectsCode(prepareRoleTx(agent({ to: CAROL })), 'RecipientNotAllowed', /not on this agent's recipient list/);
  await rejectsCode(prepareRoleTx(agent({ token: ETH })), 'WrongToken');
  await prepareRoleTx(agent({ from: AG2, token: ETH, to: CAROL, amount: 1n })); // CAROL is on AG2's list
});

test('prepareRoleTx refuses an amount above the vault balance', async () => {
  S.balance[ETH] = E / 100n;
  await rejectsCode(prepareRoleTx(daily({ amount: E / 50n })), 'InsufficientBalance');
  S.balance[lc(TOK)] = 5n * E;
  await rejectsCode(prepareRoleTx(agent({ amount: 6n * E })), 'InsufficientBalance');
});

test('recheck() re-reads the vault right before sending and refuses a stale remaining limit', async () => {
  const p = await prepareRoleTx(daily({ amount: E / 20n }));
  const before = calls.length;
  const fresh = await p.recheck();
  assert.ok(calls.length > before, 'recheck read the chain again');
  assert.equal(fresh.calldata, p.calldata);
  assert.equal(fresh.remainingAfter, E / 20n);
  spend(S.dailySpent, DK, ETH, E / 10n - E / 40n); // another spend landed in the meantime
  await rejectsCode(p.recheck(), 'OverLimit', /left/);
  S.dailySpent = {};
  S.frozen = true; // or the sentinel froze the vault
  await rejectsCode(p.recheck(), 'Frozen');
  S.frozen = false;
  S.dailyKey = STRANGER; // or the main key replaced the daily key
  await rejectsCode(p.recheck(), 'NotDailyKey');
  const a = await prepareRoleTx(agent());
  S.agents = [AG2]; delete S.policy[lc(AG)]; // revoked meanwhile
  await rejectsCode(a.recheck(), 'NotAgent');
});

test('checkRoleTx is pure: same rules on a given snapshot', () => {
  const roles = {
    time: T0, day: T0 / DAY, frozen: false, sentinel: lc(SENT),
    daily: { key: lc(DK), enabled: true, tokens: [{ token: ETH, limit: 10n, spent: 4n, remaining: 6n }] },
    agents: [],
  };
  assert.equal(checkRoleTx(roles, { vault: VAULT, role: 'daily', from: DK, token: ETH, to: BOB, amount: 6n }).remainingAfter, 0n);
  assert.throws(() => checkRoleTx(roles, { vault: VAULT, role: 'daily', from: DK, token: ETH, to: BOB, amount: 7n }), RoleTxError);
});

// ----------------------------------------------------------------- main-key setters (kinds 7-11)

const roles0 = () => ({
  time: T0, day: T0 / DAY, frozen: false, sentinel: lc(SENT),
  daily: { key: lc(DK), enabled: true, tokens: [] },
  agents: [{ agent: lc(AG) }, { agent: lc(AG2) }],
});
const policyCode = (f, code, re) => assert.throws(f, (e) => {
  assert.ok(e instanceof PolicyError, `expected PolicyError, got ${e && e.name}: ${e && e.message}`);
  assert.equal(e.code, code, e.message);
  if (re) assert.match(e.message, re);
  return true;
});
const ctx = (over = {}) => ({ vault: VAULT, roles: { ...roles0(), ...over } });
const goodAgent = (over = {}) => ({ agent: STRANGER, token: TOK, recipients: [BOB], dailyLimit: 5n, expiry: T0 + DAY, ...over });

test('SetDailyKey (7): <= 8 tokens, equal lengths, no duplicates, no zero limit, not the vault; disable = (0, [], [])', () => {
  const ok = (f) => checkMainKeyPolicy(KIND_V2.SetDailyKey, f, ctx());
  ok({ key: DK, tokens: [ETH, TOK], limits: [1n, 2n] });
  ok({ key: ZERO, tokens: [], limits: [] }); // disable
  const toks = Array.from({ length: 9 }, (_, i) => '0x' + (i + 1).toString(16).padStart(40, '0'));
  policyCode(() => ok({ key: DK, tokens: toks, limits: toks.map(() => 1n) }), 'BadPolicy', /at most 8/);
  policyCode(() => ok({ key: DK, tokens: [ETH, TOK], limits: [1n] }), 'BadPolicy');
  policyCode(() => ok({ key: DK, tokens: [TOK, TOK.toUpperCase().replace('0X', '0x')], limits: [1n, 2n] }), 'BadPolicy', /twice/);
  policyCode(() => ok({ key: DK, tokens: [ETH], limits: [0n] }), 'BadPolicy', /zero/);
  policyCode(() => ok({ key: VAULT, tokens: [ETH], limits: [1n] }), 'BadPolicy', /vault itself/);
  policyCode(() => ok({ key: ZERO, tokens: [ETH], limits: [1n] }), 'BadPolicy', /disable/i);
});

test('SetAgent (8): recipients 1..8 distinct non-zero not the vault, limit > 0, expiry after chain now, at most 8 agents', () => {
  const ok = (f, c = ctx()) => checkMainKeyPolicy(KIND_V2.SetAgent, f, c);
  ok(goodAgent());
  policyCode(() => ok(goodAgent({ agent: ZERO })), 'BadPolicy');
  policyCode(() => ok(goodAgent({ agent: VAULT })), 'BadPolicy', /vault itself/);
  policyCode(() => ok(goodAgent({ recipients: [] })), 'BadPolicy', /1 to 8/);
  policyCode(() => ok(goodAgent({ recipients: Array.from({ length: 9 }, (_, i) => '0x' + (i + 1).toString(16).padStart(40, '0')) })), 'BadPolicy', /1 to 8/);
  policyCode(() => ok(goodAgent({ recipients: [BOB, ZERO] })), 'BadPolicy', /zero/);
  policyCode(() => ok(goodAgent({ recipients: [VAULT] })), 'BadPolicy', /vault/);
  policyCode(() => ok(goodAgent({ recipients: [BOB, BOB.toUpperCase().replace('0X', '0x')] })), 'BadPolicy', /twice/);
  policyCode(() => ok(goodAgent({ dailyLimit: 0n })), 'BadPolicy', /zero/);
  // expiry is judged against chain time (plus a margin for the transaction to be mined), never the browser clock
  browserClock(-365);
  policyCode(() => ok(goodAgent({ expiry: T0 })), 'BadPolicy', /chain time/);
  policyCode(() => ok(goodAgent({ expiry: T0 + EXPIRY_MARGIN })), 'BadPolicy');
  ok(goodAgent({ expiry: T0 + EXPIRY_MARGIN + 1n }));
  // 8 agents: a new one is refused (TooManyAgents), an existing one may be replaced
  const eight = Array.from({ length: 8 }, (_, i) => ({ agent: '0x' + (0x100 + i).toString(16).padStart(40, '0') }));
  policyCode(() => ok(goodAgent(), ctx({ agents: eight })), 'TooManyAgents', /8 agents/);
  ok(goodAgent({ agent: eight[3].agent }), ctx({ agents: eight }));
});

test('RevokeAgent (9), SetSentinel (10), Unfreeze (11) and frozen spends', () => {
  checkMainKeyPolicy(KIND_V2.RevokeAgent, { agent: AG }, ctx());
  policyCode(() => checkMainKeyPolicy(KIND_V2.RevokeAgent, { agent: STRANGER }, ctx()), 'NotAgent');
  checkMainKeyPolicy(KIND_V2.SetSentinel, { sentinel: SENT }, ctx());
  checkMainKeyPolicy(KIND_V2.SetSentinel, { sentinel: ZERO }, ctx()); // disable
  policyCode(() => checkMainKeyPolicy(KIND_V2.SetSentinel, { sentinel: VAULT }, ctx()), 'BadPolicy', /vault itself/);
  policyCode(() => checkMainKeyPolicy(KIND_V2.Unfreeze, {}, ctx()), 'NotFrozen');
  checkMainKeyPolicy(KIND_V2.Unfreeze, {}, ctx({ frozen: true }));
  for (const [kind, f] of [[0, { to: BOB, amount: 1n }], [1, { token: TOK, to: BOB, amount: 1n }], [3, { newVault: BOB, tokens: [] }]]) {
    policyCode(() => checkMainKeyPolicy(kind, f, ctx({ frozen: true })), 'Frozen', /Unfreeze/);
    checkMainKeyPolicy(kind, f, ctx());
  }
  // settings stay allowed while frozen
  checkMainKeyPolicy(KIND_V2.SetAgent, goodAgent(), ctx({ frozen: true }));
  checkMainKeyPolicy(KIND_V2.SetSentinel, { sentinel: ZERO }, ctx({ frozen: true }));
});

test('prepareActionV2 runs the role checks before signing (chain state at the same block)', async () => {
  await assert.rejects(
    prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.SetAgent, fields: goodAgent({ expiry: T0 - 1n }) }),
    (e) => e instanceof PolicyError && e.code === 'BadPolicy',
  );
  S.agents = Array.from({ length: 8 }, (_, i) => '0x' + (0x100 + i).toString(16).padStart(40, '0'));
  for (const a of S.agents) S.policy[lc(a)] = { token: ETH, dailyLimit: 1n, expiry: T0 + DAY, recipients: [BOB] };
  await assert.rejects(
    prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.SetAgent, fields: goodAgent() }),
    (e) => e instanceof PolicyError && e.code === 'TooManyAgents',
  );
  // the policy message wins over the encoder's shape error (9 recipients / 9 tokens)
  const nine = Array.from({ length: 9 }, (_, i) => '0x' + (0x200 + i).toString(16).padStart(40, '0'));
  await assert.rejects(
    prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.SetAgent, fields: goodAgent({ agent: S.agents[0], recipients: nine }) }),
    (e) => e instanceof PolicyError && /1 to 8/.test(e.message),
  );
  await assert.rejects(
    prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.SetDailyKey, fields: { key: DK, tokens: nine, limits: nine.map(() => 1n) } }),
    (e) => e instanceof PolicyError && /at most 8/.test(e.message),
  );
  const p = await prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.SetAgent, fields: goodAgent({ agent: S.agents[0] }) });
  assert.equal(p.nonce, 7n);
  await assert.rejects(prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.Unfreeze, fields: {} }), PolicyError);
  S.frozen = true;
  await prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.Unfreeze, fields: {} });
  await assert.rejects(
    prepareActionV2({ url: URL_, chainId: CHAIN, kit: mainKit, kind: KIND_V2.TransferETH, fields: { to: BOB, amount: 1n } }),
    (e) => e instanceof PolicyError && e.code === 'Frozen',
  );
  assert.ok(calls.every((b) => b === '0x10'), 'every read at the pinned block');
});

test('decodeRevert names the stage-3 errors', () => {
  assert.match(decodeRevert(sel('Frozen()')), /^Frozen/);
  assert.match(decodeRevert(sel('OverLimit(uint256)') + w(5)), /OverLimit.*5/);
  assert.match(decodeRevert(sel('NoLimit(address)') + w(BigInt(TOK))), new RegExp(`NoLimit.*${TOK.slice(2)}`));
  for (const n of ['NotSentinel', 'NotDailyKey', 'BadPolicy', 'BadRecipient', 'NotAgent', 'AgentExpired', 'RecipientNotAllowed', 'WrongToken', 'TooManyAgents']) {
    assert.match(decodeRevert(sel(`${n}()`)), new RegExp(`^${n}`));
  }
});

// ----------------------------------------------------------------- Task 6 follow-ups

test('recheck({ from }) refuses when the wallet account changed, and passes for the same account (any case)', async () => {
  const p = await prepareRoleTx(daily());
  await rejectsCode(p.recheck({ from: STRANGER }), 'WrongWallet', /not 0x/);
  await rejectsCode(p.recheck({ from: null }), 'WrongWallet', /now none/);
  const fresh = await p.recheck({ from: DK.toUpperCase().replace('0X', '0x') });
  assert.equal(fresh.calldata, p.calldata);
  const s = await prepareRoleTx({ rpc: URL_, vault: VAULT, role: 'sentinel', from: SENT });
  await rejectsCode(s.recheck({ from: DK }), 'WrongWallet');
  assert.equal((await s.recheck({ from: SENT })).from, lc(SENT));
});

test('an agent spend is refused when the agent expires within AGENT_SPEND_MARGIN (chain time)', async () => {
  assert.equal(AGENT_SPEND_MARGIN, 120n);
  S.policy[lc(AG2)].expiry = S.time + AGENT_SPEND_MARGIN;
  await rejectsCode(prepareRoleTx(agent({ from: AG2, token: ETH, amount: 1n })), 'ExpiresSoon', /120 s/);
  S.policy[lc(AG2)].expiry = S.time + AGENT_SPEND_MARGIN + 1n;
  const p = await prepareRoleTx(agent({ from: AG2, token: ETH, amount: 1n }));
  S.time += 2n; // the chain moved on before Send: recheck() refuses
  await rejectsCode(p.recheck({ from: AG2 }), 'ExpiresSoon');
});

test('messages use the amount format the caller passes; no NaN without resetsIn in a snapshot', async () => {
  spend(S.dailySpent, DK, ETH, E / 20n);
  const fmt = (v) => `${v / (E / 100n)} cETH`;
  await rejectsCode(prepareRoleTx(daily({ amount: E / 10n, fmt })), 'OverLimit', /5 cETH left of 10 cETH \(spent today 5 cETH\)/);
  S.balance[ETH] = E / 100n;
  await rejectsCode(prepareRoleTx(daily({ amount: E / 50n, fmt })), 'InsufficientBalance', /holds 1 cETH.*less than 2 cETH/);
  const roles = {
    time: T0, frozen: false, sentinel: null,
    daily: { key: lc(DK), enabled: true, tokens: [{ token: ETH, limit: 10n, spent: 4n, remaining: 6n }] }, agents: [],
  };
  assert.throws(() => checkRoleTx(roles, { vault: VAULT, role: 'daily', from: DK, token: ETH, to: BOB, amount: 7n }), (e) => {
    assert.doesNotMatch(e.message, /NaN/);
    assert.match(e.message, /in 14 h 0 min/); // 10:00 UTC chain time -> 14 h to the reset
    return true;
  });
  delete roles.time;
  assert.throws(() => checkRoleTx(roles, { vault: VAULT, role: 'daily', from: DK, token: ETH, to: BOB, amount: 7n }), (e) => {
    assert.doesNotMatch(e.message, /NaN|undefined/);
    return true;
  });
});

test('secondsUntilReset: from chain time to the next 00:00 UTC; null for a missing time', () => {
  assert.equal(secondsUntilReset(T0), 14n * 3600n);
  assert.equal(secondsUntilReset(20_000n * DAY), DAY);
  assert.equal(secondsUntilReset(Number(20_000n * DAY - 1n)), 1n);
  assert.equal(secondsUntilReset(undefined), null);
  assert.equal(secondsUntilReset('x'), null);
  assert.equal(secondsUntilReset(-1n), null);
});

test('readRolesV2 / prepareRoleTx / readFrozen: no contract, or a contract without role getters -> NotV2VaultError', async () => {
  for (const kind of ['none', 'other']) {
    S.vaultCode = kind;
    await assert.rejects(readRolesV2(URL_, VAULT), (e) => e instanceof NotV2VaultError && /not a Vex V2 vault/.test(e.message));
    await assert.rejects(prepareRoleTx(daily()), NotV2VaultError);
    await assert.rejects(readFrozen(URL_, VAULT), NotV2VaultError);
  }
  S.vaultCode = undefined;
  assert.equal(await readFrozen(URL_, VAULT), false);
});
