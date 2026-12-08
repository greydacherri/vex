// Daily key, agents and sentinel of a VexV2 vault: reads at one pinned block, the checks the app runs before a role
// wallet sends dailySpend / agentSpend / freeze, and the parameter checks for the main-key setters (kinds 7-11).
// Used by the app and by e2e/flow-v3.mjs, so both run the same checks.
//
// Rules (they mirror VexV2; the contract stays the authority, the app only refuses earlier and explains why):
//  - every read of one snapshot is made at ONE block number, and "today" is that block's timestamp / 1 day: chain
//    time, never the browser clock (the contract keys spent amounts by block.timestamp / 1 days);
//  - remaining = max(0, limit - spent): a limit lowered below today's spent amount leaves 0, not a negative number;
//  - a role transaction is built only when the connected wallet IS the role, the vault is not frozen (freeze itself
//    excepted), the recipient is a valid non-zero address other than the vault (and on the agent's list), the agent
//    has not expired (block.timestamp >= expiry) and does not expire within AGENT_SPEND_MARGIN (a spend sent then
//    could land after the expiry and revert), the token is the agent's token or has a daily limit, the amount is at
//    most what is left today and at most the vault's balance;
//  - the caller re-validates with recheck({ from }) right before sending: it checks the wallet's account is still
//    the one the transaction was prepared for, reads the chain again, and throws only if the transaction would now
//    fail (another spend used up the limit, the vault was frozen, the role was replaced or revoked, the agent is
//    about to expire); otherwise it resolves to a fresh result;
//  - an address that does not answer the role getters (no code, a stage-1 vault, an older V2 build) is reported as
//    NotV2VaultError, not as a decoding error.
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { rpc } from './rpc.js';
import { call } from './vault.js';
import { bytesToHex } from './signer.js';
import { encodeDailySpend, encodeAgentSpend, encodeFreeze, KIND_V2 } from './abi.js';
import { parseAddress } from './units.js';
import { formatDuration } from './v2view.js';

const enc = new TextEncoder();
const sel = (sig) => bytesToHex(keccak_256(enc.encode(sig)).slice(0, 4));
const addrWord = (a) => a.slice(2).toLowerCase().padStart(64, '0');
const toBig = (h) => BigInt(h === '0x' ? 0 : h);
const lc = (a) => String(a).toLowerCase();

/** Token address of ETH in every role policy. */
export const ETH = '0x' + '00'.repeat(20);
/** Seconds in a day: the contract's day index is block.timestamp / DAY. */
export const DAY = 86400n;
/** VexV2.MAX_DAILY_TOKENS / MAX_AGENTS / MAX_RECIPIENTS. */
export const MAX_DAILY_TOKENS = 8;
export const MAX_AGENTS = 8;
export const MAX_RECIPIENTS = 8;
/**
 * An agent's expiry must be more than this many seconds after the chain's current time when the main key signs it:
 * the contract requires expiry > block.timestamp of the block that includes the transaction, which comes later.
 */
export const EXPIRY_MARGIN = 300n;
/**
 * An agent spend is refused when the agent expires within this many seconds of the chain's current time: the
 * transaction lands in a later block, and the contract rejects it once block.timestamp >= expiry.
 */
export const AGENT_SPEND_MARGIN = 120n;

/** What the app tells the user about the three roles (stage-3 rule: say it plainly). */
export const ROLE_NOTICE = Object.freeze({
  all: 'The daily key, agent keys and the sentinel are ordinary wallets, not post-quantum keys. Their power is capped by '
    + 'the limits the main key sets, and the main key can replace or revoke them at any time.',
  daily: 'A stolen daily key can spend up to its daily limits until the main key replaces or disables it.',
  agent: 'A stolen agent key can spend up to its daily limit, only in its token and only to its listed recipients, '
    + 'until it expires or the main key revokes it.',
  sentinel: 'A stolen sentinel can freeze the vault but cannot move funds. Only the main key can unfreeze it; if the main key '
    + 'is lost, a finished recovery gives a new main key, which can then sign Unfreeze.',
});

/** A role transaction the vault would refuse. `code` is the contract's error name (or BadAmount / InsufficientBalance). */
export class RoleTxError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'RoleTxError';
    this.code = code;
    Object.assign(this, extra);
  }
}

/** The address is not a VexV2 vault with daily key, agents and sentinel (no code, a stage-1 vault, an older build). */
export class NotV2VaultError extends Error {
  constructor(vault) {
    super(`${vault} is not a Vex V2 vault on this network (no contract there, or a contract without a daily key, `
      + 'agents and sentinel). Check the address and the network.');
    this.name = 'NotV2VaultError';
    this.code = 'NotV2Vault';
  }
}

/** Main-key action parameters the vault would refuse (BadPolicy, TooManyAgents, NotAgent, NotFrozen, Frozen). */
export class PolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PolicyError';
    this.code = code;
  }
}

const isZero = (a) => /^0x0{40}$/i.test(String(a));
const remainingOf = (limit, spent) => (spent < limit ? limit - spent : 0n);

/** Seconds from chain time `time` (BigInt or integer) to the next 00:00 UTC; null when `time` is not a valid time. */
export function secondsUntilReset(time) {
  let t;
  try { t = BigInt(time); } catch { return null; }
  if (t < 0n) return null;
  return DAY - (t % DAY);
}

// ----------------------------------------------------------------- ABI decoding (returned data)

const wordAt = (hex, i) => '0x' + hex.slice(2 + 64 * i, 66 + 64 * i);
const addrAt = (hex, i) => '0x' + hex.slice(2 + 64 * i + 24, 66 + 64 * i);

/** address[] whose offset (in bytes) is in head word `head` of `hex`. */
function addrArray(hex, head = 0) {
  const at = Number(BigInt(wordAt(hex, head)) / 32n);
  const n = Number(BigInt(wordAt(hex, at)));
  if (n > 64 || hex.length < 2 + 64 * (at + 1 + n)) throw new Error('Malformed address[] returned by the vault.');
  return Array.from({ length: n }, (_, i) => addrAt(hex, at + 1 + i));
}

// ----------------------------------------------------------------- reads

/**
 * One role getter of `vault`: a non-empty, word-aligned answer, or NotV2VaultError when the address has no code
 * (empty answer) or the contract reverts on the selector. Network errors pass through unchanged.
 */
async function roleGet(url, vault, data, block) {
  let r;
  try {
    r = await call(url, vault, data, block);
  } catch (e) {
    if (/revert/i.test(e && e.message) || (e && e.code === 3)) throw new NotV2VaultError(vault);
    throw e;
  }
  if (typeof r !== 'string' || r.length < 66 || (r.length - 2) % 64 !== 0) throw new NotV2VaultError(vault);
  return r;
}

/**
 * Which roles of `vault` are set at `block`, without limits or spent amounts: { dailyKey, agents (a count), sentinel }
 * (a disabled daily key / sentinel is null). For the vault bar: a main-key change (finalizeRecovery or RotateMain)
 * leaves every role, and `frozen`, as it was.
 */
export async function readRoleSummary(url, vault, block = 'latest') {
  const [keyH, agentsH, sentinelH] = await Promise.all(['dailyKey()', 'agents()', 'sentinel()'].map((s) => roleGet(url, vault, sel(s), block)));
  const key = lc(addrAt(keyH, 0));
  const sentinel = lc(addrAt(sentinelH, 0));
  return { dailyKey: isZero(key) ? null : key, agents: addrArray(agentsH).length, sentinel: isZero(sentinel) ? null : sentinel };
}

/** VexV2.frozen() at `block`. */
export async function readFrozen(url, vault, block = 'latest') {
  return toBig(await roleGet(url, vault, sel('frozen()'), block)) !== 0n;
}

/**
 * Roles of `vault` at one block (`block` = a number in hex, or 'latest', resolved to a number first). Amounts are
 * BigInt base units; addresses lower-case; a disabled sentinel / daily key is null.
 *   { block, time, day, resetsIn, frozen, sentinel,
 *     daily: { key, enabled, tokens: [{ token, limit, spent, remaining }] },
 *     agents: [{ agent, token, dailyLimit, expiry, recipients, spent, remaining, expired, expiresIn }] }
 * time = the block's timestamp (chain time), day = time / DAY, resetsIn = seconds until the next UTC day on chain.
 */
export async function readRolesV2(url, vault, { block = 'latest' } = {}) {
  const at = block === 'latest' ? await rpc(url, 'eth_blockNumber', []) : block;
  const get = (sig, arg = '') => roleGet(url, vault, sel(sig) + arg, at);
  const [b, frozenH, sentinelH, keyH, tokensH, agentsH] = await Promise.all([
    rpc(url, 'eth_getBlockByNumber', [at, false]), get('frozen()'), get('sentinel()'), get('dailyKey()'),
    get('dailyTokens()'), get('agents()'),
  ]);
  if (!b || b.timestamp === undefined) throw new Error(`The RPC returned no block ${at}.`);
  const time = BigInt(b.timestamp);
  const key = lc(addrAt(keyH, 0));
  const tokens = await Promise.all(addrArray(tokensH).map(async (t) => {
    const token = lc(t);
    const [l, s] = await Promise.all([get('dailyLimit(address)', addrWord(token)), get('dailySpent(address)', addrWord(token))]);
    const limit = toBig(l);
    const spent = toBig(s);
    return { token, limit, spent, remaining: remainingOf(limit, spent) };
  }));
  const agents = await Promise.all(addrArray(agentsH).map(async (a) => {
    const agent = lc(a);
    const [p, s] = await Promise.all([get('agentPolicy(address)', addrWord(agent)), get('agentSpent(address)', addrWord(agent))]);
    const dailyLimit = BigInt(wordAt(p, 1));
    const expiry = BigInt(wordAt(p, 2));
    const spent = toBig(s);
    return {
      agent, token: lc(addrAt(p, 0)), dailyLimit, expiry, recipients: addrArray(p, 3).map(lc),
      spent, remaining: remainingOf(dailyLimit, spent),
      expired: time >= expiry, expiresIn: expiry > time ? expiry - time : 0n,
    };
  }));
  const sentinel = lc(addrAt(sentinelH, 0));
  return {
    block: at, time, day: time / DAY, resetsIn: secondsUntilReset(time),
    frozen: toBig(frozenH) !== 0n,
    sentinel: isZero(sentinel) ? null : sentinel,
    daily: { key: isZero(key) ? null : key, enabled: !isZero(key), tokens },
    agents,
  };
}

// ----------------------------------------------------------------- role transactions

const ROLES = ['daily', 'agent', 'sentinel'];

function addressOr(code, input, what) {
  try {
    return lc(parseAddress(input, what));
  } catch (e) {
    throw new RoleTxError(code, e.message);
  }
}

function checkRecipient(to, vault) {
  const a = addressOr('BadRecipient', to, 'Recipient');
  if (isZero(a)) throw new RoleTxError('BadRecipient', 'Refusing to send to the zero address (funds would be burned).');
  if (a === lc(vault)) throw new RoleTxError('BadRecipient', 'Refusing to send from the vault to the vault itself.');
  return a;
}

/** Amounts in messages: base units unless the caller passes `fmt` (e.g. formatUnits with the token's decimals). */
const baseUnits = (v) => String(v);

function checkLimit(left, amount, limit, spent, roles, who, fmt) {
  if (amount > left) {
    const reset = roles.resetsIn ?? secondsUntilReset(roles.time);
    throw new RoleTxError('OverLimit', `Over today's limit for ${who}: ${fmt(left)} left of ${fmt(limit)} `
      + `(spent today ${fmt(spent)}${fmt === baseUnits ? '; base units' : ''}). The limit resets at 00:00 UTC chain time`
      + `${reset === null ? '' : `, in ${formatDuration(Number(reset))}`}.`,
    { remaining: left, limit, spent });
  }
}

/**
 * The checks of prepareRoleTx on a given roles snapshot (from readRolesV2); pure. Returns
 * { role, from, token, to, amount, calldata, remaining, remainingAfter, alreadyFrozen } or throws RoleTxError.
 * Order follows the contract's own checks. `fmt(amount)` formats amounts in messages (default: base units).
 */
export function checkRoleTx(roles, { vault, role, from, token, to, amount, fmt = baseUnits }) {
  if (!ROLES.includes(role)) throw new TypeError(`role must be one of ${ROLES.join(', ')}`);
  const wallet = addressOr(role === 'daily' ? 'NotDailyKey' : role === 'agent' ? 'NotAgent' : 'NotSentinel', from, 'Wallet');

  if (role === 'sentinel') {
    if (!roles.sentinel) throw new RoleTxError('NotSentinel', 'This vault has no sentinel. The main key can set one.');
    if (wallet !== roles.sentinel) {
      throw new RoleTxError('NotSentinel', `The connected wallet ${wallet} is not this vault's sentinel (${roles.sentinel}). Switch the wallet account.`);
    }
    return { role, from: wallet, calldata: encodeFreeze(), alreadyFrozen: roles.frozen };
  }

  if (roles.frozen) {
    throw new RoleTxError('Frozen', 'The vault is frozen by its sentinel: every spend is refused until the main key signs Unfreeze.');
  }
  let policy;
  if (role === 'daily') {
    if (!roles.daily.key) throw new RoleTxError('NotDailyKey', 'This vault has no daily key. The main key can set one.');
    if (wallet !== roles.daily.key) {
      throw new RoleTxError('NotDailyKey', `The connected wallet ${wallet} is not this vault's daily key (${roles.daily.key}). Switch the wallet account.`);
    }
  } else {
    policy = roles.agents.find((a) => a.agent === wallet);
    if (!policy) throw new RoleTxError('NotAgent', `The connected wallet ${wallet} is not an agent of this vault (never set, or revoked).`);
  }
  if (typeof amount !== 'bigint' || amount <= 0n) throw new RoleTxError('BadAmount', 'The amount must be more than zero.');
  const recipient = checkRecipient(to, vault);
  const tok = addressOr(role === 'daily' ? 'NoLimit' : 'WrongToken', token, 'Token');

  if (role === 'daily') {
    const t = roles.daily.tokens.find((x) => x.token === tok);
    if (!t) {
      throw new RoleTxError('NoLimit', `The daily key has no limit for ${isZero(tok) ? 'the native coin' : `token ${tok}`}: it can only spend the tokens the main key listed.`);
    }
    checkLimit(t.remaining, amount, t.limit, t.spent, roles, 'the daily key', fmt);
    return { role, from: wallet, token: tok, to: recipient, amount, calldata: encodeDailySpend({ token: tok, to: recipient, amount }), remaining: t.remaining, remainingAfter: t.remaining - amount };
  }

  if (roles.time >= policy.expiry) {
    throw new RoleTxError('AgentExpired', `This agent expired at ${new Date(Number(policy.expiry) * 1000).toISOString()} (chain time). The main key can renew it.`);
  }
  if (policy.expiry - roles.time <= AGENT_SPEND_MARGIN) {
    throw new RoleTxError('ExpiresSoon', `This agent expires in ${policy.expiry - roles.time} s (chain time), at `
      + `${new Date(Number(policy.expiry) * 1000).toISOString()}. A spend sent now could land after that and revert, so it is not sent. `
      + 'Ask the main key to renew the agent.');
  }
  if (tok !== policy.token) {
    throw new RoleTxError('WrongToken', `This agent may only spend ${isZero(policy.token) ? 'the native coin' : `token ${policy.token}`}.`);
  }
  if (!policy.recipients.includes(recipient)) {
    throw new RoleTxError('RecipientNotAllowed', `${recipient} is not on this agent's recipient list. The main key sets the list.`);
  }
  checkLimit(policy.remaining, amount, policy.dailyLimit, policy.spent, roles, 'this agent', fmt);
  return { role, from: wallet, token: tok, to: recipient, amount, calldata: encodeAgentSpend({ token: tok, to: recipient, amount }), remaining: policy.remaining, remainingAfter: policy.remaining - amount };
}

/** The vault's balance of `token` (ETH = ETH) at `block`. */
async function vaultBalance(url, vault, token, block) {
  if (isZero(token)) return toBig(await rpc(url, 'eth_getBalance', [vault, block]));
  return toBig(await call(url, token, sel('balanceOf(address)') + addrWord(vault), block));
}

/**
 * Build a role transaction (daily: dailySpend, agent: agentSpend, sentinel: freeze) after checking it against a
 * fresh readRolesV2 snapshot and the vault's balance at the same block. `rpc` = RPC URL, `from` = the connected
 * wallet, `token` = ETH or an ERC-20 address, `amount` = BigInt base units (token/to/amount unused for 'sentinel'),
 * `fmt` = optional amount formatter for messages (with the token's decimals; default base units).
 * Returns { ...checkRoleTx result, tx: {from, to: vault, data}, roles, recheck }. The UI calls
 * `recheck({ from: <the wallet's account now> })` right before sending: it throws RoleTxError('WrongWallet') when
 * that account is not the one the transaction was prepared for, then reads the chain again and throws RoleTxError
 * only if the transaction would now fail; otherwise it resolves to a fresh result (send that one's `tx`).
 */
export async function prepareRoleTx({ rpc: url, vault, role, from, token, to, amount, fmt = baseUnits }) {
  const v = lc(parseAddress(vault, 'Vault'));
  const roles = await readRolesV2(url, v);
  const r = checkRoleTx(roles, { vault: v, role, from, token, to, amount, fmt });
  if (role !== 'sentinel') {
    const bal = await vaultBalance(url, v, r.token, roles.block);
    if (bal < r.amount) {
      throw new RoleTxError('InsufficientBalance', `The vault holds ${fmt(bal)} of this token${fmt === baseUnits ? ' (base units)' : ''}, `
        + `less than ${fmt(r.amount)}.`, { balance: bal });
    }
  }
  return {
    ...r, roles,
    tx: { from: r.from, to: v, data: r.calldata },
    recheck: async ({ from: now } = {}) => {
      if (now !== undefined && lc(now) !== r.from) {
        throw new RoleTxError('WrongWallet', `The wallet's account is now ${now ? lc(now) : 'none'}, not ${r.from}, which this `
          + 'transaction was prepared for. Not sending. Switch back to that account, or check again.');
      }
      return prepareRoleTx({ rpc: url, vault: v, role, from, token, to, amount, fmt });
    },
  };
}

// ----------------------------------------------------------------- main-key setters

function policyAddr(input, what) {
  try {
    return lc(parseAddress(input, what));
  } catch (e) {
    throw new PolicyError('BadPolicy', e.message);
  }
}

function distinct(list, what) {
  const seen = new Set();
  for (const a of list) {
    if (seen.has(a)) throw new PolicyError('BadPolicy', `${what} ${a} is listed twice.`);
    seen.add(a);
  }
}

/**
 * Refuse main-key action parameters the vault would reject, before anything is signed. `roles` = readRolesV2 at the
 * block the action is prepared against (chain time for the agent expiry). Kinds 0, 1, 3 (spends) are refused while
 * frozen; kinds 7-11 mirror VexV2's checks (plus: the vault itself is never a role, Unfreeze only when frozen).
 */
export function checkMainKeyPolicy(kind, f, { vault, roles }) {
  const v = lc(vault);
  switch (kind) {
    case KIND_V2.TransferETH: case KIND_V2.TransferERC20: case KIND_V2.Migrate:
      if (roles.frozen) throw new PolicyError('Frozen', 'The vault is frozen by its sentinel: transfers and Migrate are refused. Sign Unfreeze first.');
      return;
    case KIND_V2.SetDailyKey: {
      const key = policyAddr(f.key, 'Daily key');
      const tokens = (f.tokens ?? []).map((t) => policyAddr(t, 'Token'));
      const limits = f.limits ?? [];
      if (key === v) throw new PolicyError('BadPolicy', 'The daily key cannot be the vault itself.');
      if (isZero(key) && tokens.length) throw new PolicyError('BadPolicy', 'To disable the daily key, give no tokens and no limits.');
      if (tokens.length > MAX_DAILY_TOKENS) throw new PolicyError('BadPolicy', `A daily key can have at most ${MAX_DAILY_TOKENS} tokens.`);
      if (limits.length !== tokens.length) throw new PolicyError('BadPolicy', 'Give exactly one limit per token.');
      distinct(tokens, 'Token');
      if (limits.some((l) => typeof l !== 'bigint' || l <= 0n)) {
        throw new PolicyError('BadPolicy', 'A daily limit cannot be zero. Leave the token out instead.');
      }
      return;
    }
    case KIND_V2.SetAgent: {
      const agent = policyAddr(f.agent, 'Agent');
      policyAddr(f.token, 'Token');
      if (isZero(agent)) throw new PolicyError('BadPolicy', 'The agent cannot be the zero address.');
      if (agent === v) throw new PolicyError('BadPolicy', 'The agent cannot be the vault itself.');
      const rec = (f.recipients ?? []).map((r) => policyAddr(r, 'Recipient'));
      if (rec.length < 1 || rec.length > MAX_RECIPIENTS) throw new PolicyError('BadPolicy', `An agent needs 1 to ${MAX_RECIPIENTS} recipients.`);
      if (rec.some(isZero)) throw new PolicyError('BadPolicy', 'A recipient cannot be the zero address.');
      if (rec.includes(v)) throw new PolicyError('BadPolicy', 'A recipient cannot be the vault itself.');
      distinct(rec, 'Recipient');
      if (typeof f.dailyLimit !== 'bigint' || f.dailyLimit <= 0n) throw new PolicyError('BadPolicy', 'The daily limit cannot be zero.');
      if (typeof f.expiry !== 'bigint' || f.expiry <= roles.time + EXPIRY_MARGIN) {
        throw new PolicyError('BadPolicy', `The expiry must be more than ${EXPIRY_MARGIN / 60n} min after the chain time now `
          + `(${new Date(Number(roles.time) * 1000).toISOString()}).`);
      }
      if (!roles.agents.some((a) => a.agent === agent) && roles.agents.length >= MAX_AGENTS) {
        throw new PolicyError('TooManyAgents', `This vault already has ${MAX_AGENTS} agents, the most allowed. Revoke one first.`);
      }
      return;
    }
    case KIND_V2.RevokeAgent: {
      const agent = policyAddr(f.agent, 'Agent');
      if (!roles.agents.some((a) => a.agent === agent)) throw new PolicyError('NotAgent', `${agent} is not an agent of this vault.`);
      return;
    }
    case KIND_V2.SetSentinel:
      if (policyAddr(f.sentinel, 'Sentinel') === v) throw new PolicyError('BadPolicy', 'The sentinel cannot be the vault itself.');
      return;
    case KIND_V2.Unfreeze:
      if (!roles.frozen) throw new PolicyError('NotFrozen', 'The vault is not frozen. Nothing to unfreeze.');
      return;
    default:
      return;
  }
}

/** Kinds whose parameters checkMainKeyPolicy checks against the roles snapshot. */
export const ROLE_CHECKED_KINDS = Object.freeze([
  KIND_V2.TransferETH, KIND_V2.TransferERC20, KIND_V2.Migrate,
  KIND_V2.SetDailyKey, KIND_V2.SetAgent, KIND_V2.RevokeAgent, KIND_V2.SetSentinel, KIND_V2.Unfreeze,
]);
