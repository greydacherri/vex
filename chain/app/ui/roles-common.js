// Shared pieces of the daily key / agent / sentinel screens: reading a vault's roles with a clear "not a Vex V2 vault"
// message, token metadata (decimals, symbol), a token picker, and the role tables. Text only via textContent (h()).
import { tokenInfo, call, hasCode } from '../lib/vault.js';
import { readRolesV2 } from '../lib/roles-v2.js';
import { parseAddress, isZeroAddress, sameAddress } from '../lib/units.js';
import { chainNow, formatDuration } from '../lib/v2view.js';
import { ethMeta, fmtAmount, tokenLabel, agentExpiry, notV2Message, readTokenDecimals } from '../lib/roles-view.js';
import { state, h, chain, rpcUrl, cs, errText } from './core.js';
import { vaultVersion } from './core-v2.js';

/** What a thief of each role can do, and that the limits are per token per UTC day (stage-3 rule: say it plainly). */
export const ROLE_PLAIN = Object.freeze({
  daily: 'The daily key is an ordinary wallet (ECDSA), not a post-quantum key. Whoever holds it can spend up to its limits '
    + 'every day until the main key replaces or disables it. Limits are per token per UTC day (they reset at 00:00 UTC, chain time), so up to twice a limit can be spent within minutes around midnight UTC.',
  agent: 'An agent is an ordinary wallet (ECDSA), not a post-quantum key. Whoever holds it can spend up to its daily limit, only in its '
    + 'token and only to its listed recipients, every day until it expires or the main key revokes it. The limit is per UTC day (00:00 UTC, chain time), so up to twice the limit can be spent within minutes around midnight UTC.',
  sentinel: 'The sentinel is an ordinary wallet (ECDSA), not a post-quantum key. It can only freeze the vault: whoever holds it '
    + 'cannot move funds, but can stop every outgoing transfer until the main key unfreezes. Recovery still works while frozen.',
});

/**
 * Check the vault address and read its roles at one block. Throws a plain "not a Vex V2 vault" message for no code,
 * a stage-1 vault, or a contract without the role getters (NotV2VaultError). Returns { vault, roles, readAt }.
 */
export async function loadRoles(input) {
  const vault = parseAddress(input, 'Vault address');
  let version;
  try {
    version = await vaultVersion(vault);
  } catch (e) { // a contract that is neither vault kind
    if (/is not a Vex vault/.test(errText(e))) throw new Error(`The contract at ${vault} is not a Vex V2 vault. Check the address and the network.`);
    throw e;
  }
  const msg = notV2Message(version, vault, chain().name);
  if (msg) throw new Error(msg);
  const roles = await readRolesV2(rpcUrl(), vault);
  return { vault, roles, readAt: Date.now() };
}

const metaCache = new Map();

const SEL_DECIMALS = '0x313ce567'; // decimals()

/** Decimals (exact 32-byte answer, 0..77, else null) and symbol of a token contract. */
async function readMeta(t) {
  const url = rpcUrl();
  if (!(await hasCode(url, t))) return { token: t, symbol: '?', decimals: null, error: 'there is no contract at that address on this network' };
  const decimals = await readTokenDecimals(() => call(url, t, SEL_DECIMALS));
  if (decimals === null) return { token: t, symbol: '?', decimals: null, error: 'its decimals() did not return a valid value (one 32-byte word, 0 to 77)' };
  const symbol = await tokenInfo(url, t, t).then((i) => i.symbol, () => '?');
  return { token: t, symbol, decimals };
}

/**
 * { token, decimals, symbol } of `token` on the selected network (ETH = the chain's currency). Cached per chain.
 * A token whose decimals cannot be read exactly gets decimals: null (amounts are then shown in base units, and the
 * token picker refuses it): refuse rather than guess.
 */
export function tokenMeta(token) {
  const t = String(token).toLowerCase();
  if (isZeroAddress(t)) return Promise.resolve(ethMeta(chain().currency));
  const key = `${state.chainId}:${t}`;
  if (!metaCache.has(key)) {
    metaCache.set(key, readMeta(t).then((m) => { if (m.decimals === null) metaCache.delete(key); return m; })
      .catch((e) => { metaCache.delete(key); return { token: t, symbol: '?', decimals: null, error: errText(e) }; }));
  }
  return metaCache.get(key);
}

/** Metadata of every token a roles snapshot mentions: Map(token -> meta). */
export async function roleMetas(roles) {
  const tokens = new Set([...roles.daily.tokens.map((t) => t.token), ...roles.agents.map((a) => a.token)]);
  const out = new Map();
  await Promise.all([...tokens].map(async (t) => out.set(t, await tokenMeta(t))));
  return out;
}

/**
 * Token picker: the chain's currency, or an ERC-20 address. get() resolves to the token's metadata (refusing a
 * non-contract, the vault itself, or unknown decimals); set(token) pre-fills it.
 */
export function tokenPicker(vault, label = 'Token') {
  const sel = h('select', {}, h('option', { value: 'eth', text: `${chain().currency} (native)` }), h('option', { value: 'erc20', text: 'ERC-20 token' }));
  const addr = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… token contract', spellcheck: 'false', autocomplete: 'off', hidden: true });
  const info = h('span', { class: 'mono-l' });
  const sync = () => { addr.hidden = sel.value !== 'erc20'; info.textContent = ''; };
  sel.addEventListener('change', sync);
  const el = h('div', {}, h('label', { text: label }), h('div', { class: 'row' }, sel, addr), info);
  return {
    el,
    set(token) {
      sel.value = isZeroAddress(token) ? 'eth' : 'erc20';
      addr.value = isZeroAddress(token) ? '' : cs(token);
      sync();
    },
    disable(on) { sel.disabled = on; addr.disabled = on; },
    async get() {
      if (sel.value === 'eth') return ethMeta(chain().currency);
      const a = parseAddress(addr.value, 'Token address');
      if (isZeroAddress(a) || sameAddress(a, vault)) throw new Error('That is not a token contract.');
      const m = await tokenMeta(a);
      if (m.decimals === null) throw new Error(`Cannot read the decimals of ${a}${m.error ? `: ${m.error}` : ''}.`);
      info.textContent = `${m.symbol} · ${m.decimals} decimals`;
      return m;
    },
  };
}

/** A small table: header cells and rows of cells (strings or nodes). */
export function table(head, rows) {
  return h('table', { class: 'roles' },
    h('thead', {}, h('tr', {}, head.map((c) => h('th', { text: c })))),
    h('tbody', {}, rows.map((r) => h('tr', {}, r.map((c) => (c instanceof Node ? h('td', {}, c) : h('td', { text: String(c) })))))));
}

/** The daily key's per-token limits with today's spent and remaining amounts, in token units. */
export function dailyTable(roles, metas) {
  return table(['Token', 'Limit per day', 'Spent today', 'Left today'], roles.daily.tokens.map((t) => {
    const m = metas.get(t.token);
    return [tokenLabel(m), fmtAmount(t.limit, m), fmtAmount(t.spent, m), fmtAmount(t.remaining, m)];
  }));
}

export const badge = (kind, text) => h('span', { class: `badge ${kind}`, text });

/** Expiry cell that counts down by itself (chain time = the snapshot's block time + time since it was read). */
export function expiryCell(expiry, roles, readAt) {
  const el = h('span');
  const paint = () => {
    const st = agentExpiry(expiry, chainNow(Number(roles.time), readAt));
    el.replaceChildren(
      h('span', { class: 'mono', text: new Date(Number(expiry) * 1000).toISOString().replace('.000Z', 'Z') }), ' ',
      st.expired ? badge('bad', 'expired') : st.soon ? badge('bad', st.text) : h('span', { class: 'mono-l', text: st.text }),
    );
    return st;
  };
  paint();
  const timer = setInterval(() => { if (!el.isConnected) clearInterval(timer); else paint(); }, 15000);
  return el;
}

/** One agent's policy as rows of [label, value]. */
export function agentRows(p, roles, readAt, m) {
  return [
    ['Agent', cs(p.agent)],
    ['Token', tokenLabel(m)],
    ['Recipients', h('span', { class: 'mono' }, ...p.recipients.flatMap((r, i) => [i ? h('br') : null, cs(r)]))],
    ['Limit per day', fmtAmount(p.dailyLimit, m)],
    ['Spent today', fmtAmount(p.spent, m)],
    ['Left today', fmtAmount(p.remaining, m)],
    ['Expiry (chain time)', expiryCell(p.expiry, roles, readAt)],
  ];
}

/** [label, value] rows as a definition list (values: strings or nodes). */
export function dl(rows) {
  return h('dl', { class: 'kvlist' }, rows.flatMap(([k, v]) => [h('dt', { text: k }),
    v instanceof Node ? h('dd', {}, v) : h('dd', { class: /^0x/.test(v) ? 'mono' : '', text: String(v) })]));
}

/** "Limits reset at 00:00 UTC (chain time), in 3 h 5 min." */
export const resetText = (roles) => `Limits reset at 00:00 UTC (chain time)${roles.resetsIn === null ? '' : `, in ${formatDuration(Number(roles.resetsIn))}`}.`;

