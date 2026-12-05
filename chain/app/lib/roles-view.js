// Pure helpers for the daily key / agent / sentinel screens: which roles a wallet holds, agent expiry status,
// amounts with token decimals, and the main-key forms (limits, recipients, expiry). No DOM, no network.
import { parseAddress, parseUnits, formatUnits, isZeroAddress, parseDecimals, MAX_DECIMALS, formatTokenAmount } from './units.js';
import { formatDuration } from './v2view.js';
import { AGENT_SPEND_MARGIN, MAX_DAILY_TOKENS, MAX_RECIPIENTS, DAY, ETH } from './roles-v2.js';

const lc = (a) => String(a).toLowerCase();

/**
 * The roles `account` holds in a readRolesV2 snapshot. A wallet can hold several (e.g. daily key and sentinel).
 * Returns { daily: bool, agent: policy|null, sentinel: bool, any: bool, names: ['daily key', 'agent', 'sentinel'] }.
 */
export function detectRoles(roles, account) {
  const a = account ? lc(account) : null;
  const daily = !!a && !!roles.daily.key && roles.daily.key === a;
  const agent = (a && roles.agents.find((p) => p.agent === a)) || null;
  const sentinel = !!a && !!roles.sentinel && roles.sentinel === a;
  const names = [daily && 'daily key', agent && 'agent', sentinel && 'sentinel'].filter(Boolean);
  return { daily, agent, sentinel, any: names.length > 0, names };
}

/**
 * An agent's expiry at chain time `now` (seconds, BigInt or number): { expired, soon, secondsLeft, text }.
 * `soon` = expires within AGENT_SPEND_MARGIN: a spend sent now could land after the expiry, so the app refuses it.
 */
export function agentExpiry(expiry, now) {
  const left = BigInt(expiry) - BigInt(now);
  if (left <= 0n) return { expired: true, soon: false, secondsLeft: 0, text: 'expired' };
  const soon = left <= AGENT_SPEND_MARGIN;
  return {
    expired: false, soon, secondsLeft: Number(left),
    text: soon ? `expires in ${left} s: too close to spend safely` : `expires in ${formatDuration(Number(left))}`,
  };
}

/** Token display data: ETH = the chain's currency with 18 decimals. */
export const ethMeta = (currency = 'ETH') => ({ token: ETH, decimals: 18, symbol: currency });

/** A base-unit amount with the token's decimals and symbol; base units when the decimals are unknown. */
export function fmtAmount(v, meta) {
  return formatTokenAmount(v, meta ? meta.decimals : null, meta && Number.isInteger(meta.decimals) ? meta.symbol : '');
}

/** The label of a token: "ETH" or "SYM (0x…)". */
export function tokenLabel(meta) {
  if (!meta) return '?';
  return isZeroAddress(meta.token) ? meta.symbol : `${meta.symbol} (${meta.token})`;
}

/** The most a role can spend now: min(remaining today, vault balance). */
export const maxSpendable = (remaining, balance) => (BigInt(remaining) < BigInt(balance) ? BigInt(remaining) : BigInt(balance));

/** Largest uint256: no amount, limit or balance can exceed it. */
export const MAX_UINT256 = (1n << 256n) - 1n;
export { parseDecimals, MAX_DECIMALS }; // defined in units.js (vault.js tokenInfo uses it too)

/** Read decimals with `callDecimals()` (resolves to the raw eth_call answer); a revert or bad answer gives null. */
export async function readTokenDecimals(callDecimals) {
  let hex;
  try { hex = await callDecimals(); } catch { return null; }
  return parseDecimals(hex);
}

/** Decimal amount typed by a person -> base units with the token's decimals; refuses zero, > uint256, unknown decimals. */
export function parseTokenAmount(input, meta, what = 'Amount') {
  if (!meta || !Number.isInteger(meta.decimals) || meta.decimals < 0 || meta.decimals > MAX_DECIMALS) {
    throw new Error(`${what}: the token's decimals are unknown, so the amount cannot be read safely.`);
  }
  let v;
  try { v = parseUnits(input, meta.decimals); } catch (e) { throw new Error(`${what}: ${e.message}`); }
  if (v === 0n) throw new Error(`${what} must be more than zero.`);
  if (v > MAX_UINT256) throw new Error(`${what} is too large: it does not fit in a uint256 (at most ${formatUnits(MAX_UINT256, meta.decimals)}).`);
  return v;
}

/**
 * Daily-key limit rows -> SetDailyKey arrays. `rows` = [{ meta, amount }] (meta from the token picker, amount as
 * typed). Returns { tokens, limits } (tokens lower-case); refuses more than 8 tokens, duplicates, zero amounts.
 */
export function dailyLimitFields(rows) {
  if (!rows.length) throw new Error('Add at least one token with a daily limit, or disable the daily key instead.');
  if (rows.length > MAX_DAILY_TOKENS) throw new Error(`A daily key can have at most ${MAX_DAILY_TOKENS} tokens.`);
  const tokens = rows.map((r) => lc(r.meta.token));
  const dup = tokens.find((t, i) => tokens.indexOf(t) !== i);
  if (dup !== undefined) throw new Error(`${isZeroAddress(dup) ? 'ETH' : `Token ${dup}`} is listed twice.`);
  const limits = rows.map((r) => parseTokenAmount(r.amount, r.meta, `Daily limit for ${tokenLabel(r.meta)}`));
  return { tokens, limits };
}

/** Recipients typed one per line (or separated by commas / spaces) -> 1..8 distinct non-zero addresses, lower-case. */
export function parseRecipients(text, vault = null) {
  const parts = String(text ?? '').split(/[\s,;]+/).filter(Boolean);
  if (parts.length < 1 || parts.length > MAX_RECIPIENTS) throw new Error(`An agent needs 1 to ${MAX_RECIPIENTS} recipients (one per line).`);
  const out = parts.map((p, i) => lc(parseAddress(p, `Recipient ${i + 1}`)));
  out.forEach((a, i) => {
    if (isZeroAddress(a)) throw new Error(`Recipient ${i + 1} is the zero address.`);
    if (vault && a === lc(vault)) throw new Error(`Recipient ${i + 1} is the vault itself.`);
  });
  const dup = out.find((a, i) => out.indexOf(a) !== i);
  if (dup) throw new Error(`Recipient ${dup} is listed twice.`);
  return out;
}

const UNIT_SECONDS = Object.freeze({ hours: 3600n, days: DAY });

/** "Valid for N hours/days" from chain time `now` -> the expiry timestamp (BigInt). N is a whole number, 1..3650 days. */
export function expiryFrom(now, count, unit) {
  const per = UNIT_SECONDS[unit];
  if (!per) throw new TypeError('unit must be hours or days');
  const s = String(count ?? '').trim();
  if (!/^\d+$/.test(s) || BigInt(s) === 0n) throw new Error('"Valid for" must be a whole number above zero.');
  const secs = BigInt(s) * per;
  if (secs > 3650n * DAY) throw new Error('"Valid for" can be at most 10 years.');
  return BigInt(now) + secs;
}

/** "daily key / 2 agents / sentinel" for the roles set in a readRoleSummary result, or null when none is set. */
export function rolesActiveText(r) {
  if (!r) return null;
  const parts = [];
  if (r.dailyKey) parts.push('daily key');
  if (r.agents > 0) parts.push(`${r.agents} agent${r.agents === 1 ? '' : 's'}`);
  if (r.sentinel) parts.push('sentinel');
  return parts.length ? parts.join(' / ') : null;
}

/** A main-key change keeps every role (stage-3 rule: say it wherever a new main key is made or the roles are shown). */
export const ROLES_KEPT = 'The daily key, agents and sentinel set before stay in place (and a freeze stays on) — review them in Settings.';

/** The "not a Vex V2 vault" message for detectVaultVersion's answer (0 = no code, 1 = stage-1); null for 2. */
export function notV2Message(version, vault, chainName) {
  if (version === 2) return null;
  if (version === 0) return `There is no contract at ${vault} on ${chainName}: not a Vex V2 vault. Check the address and the network.`;
  return `${vault} is a stage-1 Vex vault, not a Vex V2 vault: it has no daily key, agents or sentinel.`;
}
