// Pure helpers of the daily key / agent / sentinel screens (lib/roles-view.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  detectRoles, agentExpiry, ethMeta, fmtAmount, tokenLabel, maxSpendable, parseTokenAmount, dailyLimitFields,
  parseRecipients, expiryFrom, notV2Message, parseDecimals, readTokenDecimals, MAX_UINT256, rolesActiveText, ROLES_KEPT,
} from '../lib/roles-view.js';
import { ETH, DAY, AGENT_SPEND_MARGIN } from '../lib/roles-v2.js';
import { toChecksumAddress } from '../lib/units.js';

const DK = '0x' + 'd1'.repeat(20);
const AG = '0x' + 'a1'.repeat(20);
const SENT = '0x' + '5e'.repeat(20);
const BOB = '0x' + 'b0'.repeat(20);
const CAROL = '0x' + 'c0'.repeat(20);
const VAULT = '0x' + 'ab'.repeat(20);
const TOK = '0x' + '70'.repeat(20);
const E = 10n ** 18n;
const USDC = { token: TOK, decimals: 6, symbol: 'USDC' };

const roles = (over = {}) => ({
  time: 1000n, frozen: false, sentinel: SENT,
  daily: { key: DK, enabled: true, tokens: [] },
  agents: [{ agent: AG, token: TOK, recipients: [BOB], expiry: 5000n }],
  ...over,
});

test('detectRoles: daily key, agent, sentinel, several at once, none; any case; never for a missing account', () => {
  assert.deepEqual(detectRoles(roles(), DK.toUpperCase().replace('0X', '0x')).names, ['daily key']);
  const a = detectRoles(roles(), AG);
  assert.equal(a.agent.agent, AG);
  assert.equal(a.daily, false);
  assert.deepEqual(detectRoles(roles(), SENT).names, ['sentinel']);
  assert.deepEqual(detectRoles(roles({ sentinel: DK }), DK).names, ['daily key', 'sentinel']);
  const none = detectRoles(roles(), BOB);
  assert.equal(none.any, false);
  assert.deepEqual(none.names, []);
  assert.equal(detectRoles(roles({ sentinel: null, daily: { key: null, tokens: [] } }), null).any, false);
  assert.equal(detectRoles(roles({ daily: { key: null, tokens: [] } }), '').any, false);
});

test('agentExpiry: expired at expiry, "soon" within AGENT_SPEND_MARGIN, a countdown otherwise', () => {
  assert.deepEqual(agentExpiry(100n, 100n), { expired: true, soon: false, secondsLeft: 0, text: 'expired' });
  assert.equal(agentExpiry(100n, 250).expired, true);
  const soon = agentExpiry(100n + AGENT_SPEND_MARGIN, 100n);
  assert.equal(soon.soon, true);
  assert.match(soon.text, /120 s/);
  const ok = agentExpiry(100n + AGENT_SPEND_MARGIN + 1n, 100);
  assert.equal(ok.soon, false);
  assert.equal(ok.text, 'expires in 2 min');
  assert.equal(agentExpiry(7n * DAY + 3n * 3600n, 0n).text, 'expires in 7 d 3 h');
});

test('fmtAmount / tokenLabel: token decimals and symbol; base units when the decimals are unknown', () => {
  assert.equal(fmtAmount(E / 20n, ethMeta('ETH')), '0.05 ETH');
  assert.equal(fmtAmount(1_500_000n, USDC), '1.5 USDC');
  assert.equal(fmtAmount(0n, USDC), '0 USDC');
  assert.equal(fmtAmount(123n, { token: TOK, decimals: null, symbol: '?' }), '123 base units (unknown decimals)');
  assert.equal(fmtAmount(7n, undefined), '7 base units (unknown decimals)');
  assert.equal(tokenLabel(ethMeta('ETH')), 'ETH');
  assert.equal(tokenLabel(USDC), `USDC (${TOK})`);
  assert.equal(tokenLabel(undefined), '?');
  assert.equal(ethMeta().token, ETH);
});

test('maxSpendable = min(remaining today, vault balance)', () => {
  assert.equal(maxSpendable(5n, 9n), 5n);
  assert.equal(maxSpendable(9n, 5n), 5n);
  assert.equal(maxSpendable(0n, 5n), 0n);
});

test('parseTokenAmount: decimals-aware; refuses zero, excess precision and unknown decimals', () => {
  assert.equal(parseTokenAmount('1.5', USDC), 1_500_000n);
  assert.equal(parseTokenAmount('0.1', ethMeta()), E / 10n);
  assert.throws(() => parseTokenAmount('0', USDC), /more than zero/);
  assert.throws(() => parseTokenAmount('0.0000001', USDC), /more than 6 decimals/);
  assert.throws(() => parseTokenAmount('-1', USDC), /positive decimal/);
  assert.throws(() => parseTokenAmount('1', { token: TOK, decimals: null }), /decimals are unknown/);
});

test('dailyLimitFields: tokens and limits in base units; refuses none, more than 8, duplicates, zero', () => {
  assert.deepEqual(dailyLimitFields([{ meta: ethMeta(), amount: '0.1' }, { meta: USDC, amount: '250' }]),
    { tokens: [ETH, TOK], limits: [E / 10n, 250_000_000n] });
  assert.throws(() => dailyLimitFields([]), /at least one token/);
  const nine = Array.from({ length: 9 }, (_, i) => ({ meta: { ...USDC, token: '0x' + (i + 1).toString(16).padStart(40, '0') }, amount: '1' }));
  assert.throws(() => dailyLimitFields(nine), /at most 8/);
  assert.throws(() => dailyLimitFields([{ meta: ethMeta(), amount: '1' }, { meta: ethMeta(), amount: '2' }]), /ETH is listed twice/);
  assert.throws(() => dailyLimitFields([{ meta: USDC, amount: '1' }, { meta: { ...USDC, token: TOK.toUpperCase().replace('0X', '0x') }, amount: '2' }]), /listed twice/);
  assert.throws(() => dailyLimitFields([{ meta: USDC, amount: '0' }]), /Daily limit for USDC.*more than zero/);
});

test('parseRecipients: 1..8 distinct non-zero addresses, not the vault; lines, commas or spaces', () => {
  assert.deepEqual(parseRecipients(`${toChecksumAddress(BOB)}\n ${CAROL} `), [BOB, CAROL]);
  assert.deepEqual(parseRecipients(`${BOB}, ${CAROL}`), [BOB, CAROL]);
  assert.throws(() => parseRecipients(''), /1 to 8/);
  assert.throws(() => parseRecipients(Array.from({ length: 9 }, (_, i) => '0x' + (i + 1).toString(16).padStart(40, '0')).join('\n')), /1 to 8/);
  assert.throws(() => parseRecipients(`${BOB}\n${BOB.toUpperCase().replace('0X', '0x')}`), /listed twice/);
  assert.throws(() => parseRecipients(ETH), /zero address/);
  assert.throws(() => parseRecipients(VAULT, VAULT), /vault itself/);
  assert.throws(() => parseRecipients('0x1234'), /Recipient 1 must be 0x/);
});

test('expiryFrom: chain time + whole hours or days; refuses zero, fractions and more than 10 years', () => {
  assert.equal(expiryFrom(1000n, '30', 'days'), 1000n + 30n * DAY);
  assert.equal(expiryFrom(1000, '2', 'hours'), 1000n + 7200n);
  assert.throws(() => expiryFrom(0n, '0', 'days'), /above zero/);
  assert.throws(() => expiryFrom(0n, '1.5', 'days'), /whole number/);
  assert.throws(() => expiryFrom(0n, '3651', 'days'), /10 years/);
  assert.throws(() => expiryFrom(0n, '1', 'weeks'), TypeError);
});

test('notV2Message: no contract and stage-1 vaults get a plain "not a Vex V2 vault"; V2 gets none', () => {
  assert.match(notV2Message(0, VAULT, 'Local (anvil)'), /no contract at .* on Local \(anvil\): not a Vex V2 vault/);
  assert.match(notV2Message(1, VAULT, 'X'), /stage-1 Vex vault, not a Vex V2 vault/);
  assert.equal(notV2Message(2, VAULT, 'X'), null);
});

test('parseDecimals: only an exact 32-byte word with a value 0..77; everything else is unknown (null)', () => {
  const word = (v) => '0x' + BigInt(v).toString(16).padStart(64, '0');
  assert.equal(parseDecimals(word(18)), 18);
  assert.equal(parseDecimals(word(6)), 6);
  assert.equal(parseDecimals(word(0)), 0); // a real 0-decimals token answers a full word
  assert.equal(parseDecimals(word(77)), 77);
  assert.equal(parseDecimals(word(78)), null);
  assert.equal(parseDecimals(word(2n ** 255n)), null);
  assert.equal(parseDecimals('0x'), null); // empty answer (no code, or an empty fallback): not "0 decimals"
  assert.equal(parseDecimals('0x12'), null); // short
  assert.equal(parseDecimals(word(18) + '00'.repeat(32)), null); // more than one word
  assert.equal(parseDecimals('0x' + 'zz'.repeat(32)), null);
  assert.equal(parseDecimals(undefined), null);
});

test('readTokenDecimals: a revert or a bad answer is unknown (null), a valid word is its value', async () => {
  assert.equal(await readTokenDecimals(async () => '0x' + '0'.repeat(62) + '12'), 18);
  assert.equal(await readTokenDecimals(async () => { throw new Error('execution reverted'); }), null);
  assert.equal(await readTokenDecimals(async () => '0x'), null);
  assert.equal(await readTokenDecimals(async () => '0x' + 'ff'.repeat(32)), null);
});

test('parseTokenAmount: an amount above uint256 gets a plain "too large" message, not an encoder TypeError', () => {
  const m77 = { token: TOK, decimals: 77, symbol: 'BIG' };
  assert.equal(parseTokenAmount('1', m77), 10n ** 77n);
  assert.throws(() => parseTokenAmount('10', m77), /too large.*uint256/);
  assert.throws(() => parseTokenAmount(MAX_UINT256.toString() + '0', { token: TOK, decimals: 0, symbol: 'Z' }), /too large/);
  assert.equal(parseTokenAmount(MAX_UINT256.toString(), { token: TOK, decimals: 0, symbol: 'Z' }), MAX_UINT256);
  assert.throws(() => parseTokenAmount('1', { token: TOK, decimals: 78, symbol: 'X' }), /decimals are unknown/);
});

test('rolesActiveText lists the roles set (the vault bar keeps them visible after a main-key change)', () => {
  assert.equal(rolesActiveText(null), null);
  assert.equal(rolesActiveText({ dailyKey: null, agents: 0, sentinel: null }), null);
  assert.equal(rolesActiveText({ dailyKey: DK, agents: 0, sentinel: null }), 'daily key');
  assert.equal(rolesActiveText({ dailyKey: null, agents: 1, sentinel: null }), '1 agent');
  assert.equal(rolesActiveText({ dailyKey: DK, agents: 3, sentinel: AG }), 'daily key / 3 agents / sentinel');
  assert.match(ROLES_KEPT, /daily key, agents and sentinel set before stay in place/);
  assert.match(ROLES_KEPT, /Settings/);
});
