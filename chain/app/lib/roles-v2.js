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
//    has not expired (block.timestamp >= expiry), the token is the agent's token or has a daily limit, the amount is
//    at most what is left today and at most the vault's balance;
//  - the caller re-validates with recheck() right before sending: it reads the chain again and throws if anything
//    changed (another spend landed, the vault was frozen, the role was replaced or revoked).
import { keccak_256 } from '../vendor/noble-hashes/sha3.js';
import { rpc } from './rpc.js';
import { call } from './vault.js';
import { bytesToHex } from './signer.js';
import { encodeDailySpend, encodeAgentSpend, encodeFreeze, KIND_V2 } from './abi.js';
import { parseAddress } from './units.js';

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

/** What the app tells the user about the three roles (stage-3 rule: say it plainly). */
export const ROLE_NOTICE = Object.freeze({
  all: 'The daily key, agent keys and the sentinel are ordinary wallets, not post-quantum keys. Their power is capped by '
    + 'the limits the main key sets, and the main key can replace or revoke them at any time.',
  daily: 'A stolen daily key can spend up to its daily limits until the main key replaces or disables it.',
  agent: 'A stolen agent key can spend up to its daily limit, only in its token and only to its listed recipients, '
    + 'until it expires or the main key revokes it.',
  sentinel: 'A stolen sentinel can freeze the vault but cannot move funds; the main key (or a finished recovery) unfreezes it.',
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

/** VexV2.frozen() at `block`. */
export async function readFrozen(url, vault, block = 'latest') {
  return toBig(await call(url, vault, sel('frozen()'), block)) !== 0n;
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
  const get = (sig, arg = '') => call(url, vault, sel(sig) + arg, at);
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
    block: at, time, day: time / DAY, resetsIn: DAY - (time % DAY),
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

function checkLimit(left, amount, limit, spent, roles, who) {
  if (amount > left) {
    throw new RoleTxError('OverLimit', `Over today's limit for ${who}: ${left} left of ${limit} (spent today ${spent}; base units). `
      + `The limit resets at 00:00 UTC chain time, in about ${Math.ceil(Number(roles.resetsIn) / 60)} min.`,
    { remaining: left, limit, spent });
  }
}

/**
 * The checks of prepareRoleTx on a given roles snapshot (from readRolesV2); pure. Returns
 * { role, from, token, to, amount, calldata, remaining, remainingAfter, alreadyFrozen } or throws RoleTxError.
 * Order follows the contract's own checks.
 */
export function checkRoleTx(roles, { vault, role, from, token, to, amount }) {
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
      throw new RoleTxError('NoLimit', `The daily key has no limit for ${isZero(tok) ? 'ETH' : `token ${tok}`}: it can only spend the tokens the main key listed.`);
    }
    checkLimit(t.remaining, amount, t.limit, t.spent, roles, 'the daily key');
    return { role, from: wallet, token: tok, to: recipient, amount, calldata: encodeDailySpend({ token: tok, to: recipient, amount }), remaining: t.remaining, remainingAfter: t.remaining - amount };
  }

  if (roles.time >= policy.expiry) {
    throw new RoleTxError('AgentExpired', `This agent expired at ${new Date(Number(policy.expiry) * 1000).toISOString()} (chain time). The main key can renew it.`);
  }
  if (tok !== policy.token) {
    throw new RoleTxError('WrongToken', `This agent may only spend ${isZero(policy.token) ? 'ETH' : `token ${policy.token}`}.`);
  }
  if (!policy.recipients.includes(recipient)) {
    throw new RoleTxError('RecipientNotAllowed', `${recipient} is not on this agent's recipient list. The main key sets the list.`);
  }
  checkLimit(policy.remaining, amount, policy.dailyLimit, policy.spent, roles, 'this agent');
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
 * wallet, `token` = ETH or an ERC-20 address, `amount` = BigInt base units (token/to/amount unused for 'sentinel').
 * Returns { ...checkRoleTx result, tx: {from, to: vault, data}, roles, recheck }. The UI calls `recheck()` right
 * before sending: it reads the chain again and resolves to a fresh result, or throws RoleTxError.
 */
export async function prepareRoleTx({ rpc: url, vault, role, from, token, to, amount }) {
  const v = lc(parseAddress(vault, 'Vault'));
  const roles = await readRolesV2(url, v);
  const r = checkRoleTx(roles, { vault: v, role, from, token, to, amount });
  if (role !== 'sentinel') {
    const bal = await vaultBalance(url, v, r.token, roles.block);
    if (bal < r.amount) {
      throw new RoleTxError('InsufficientBalance', `The vault holds ${bal} of this token (base units), less than ${r.amount}.`, { balance: bal });
    }
  }
  return {
    ...r, roles,
    tx: { from: r.from, to: v, data: r.calldata },
    recheck: () => prepareRoleTx({ rpc: url, vault: v, role, from, token, to, amount }),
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
