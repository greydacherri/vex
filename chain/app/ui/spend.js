// Spend screen: the daily key or an agent of a V2 vault (an ordinary wallet) spends within its limits. No main kit.
// Connect wallet + vault address -> which role the wallet holds, today's remaining (token units), allowed recipients,
// expiry -> Review (prepareRoleTx) -> Send: the wallet's account must still be `from` and recheck() must pass first.
import * as wallet from '../lib/wallet.js';
import { simulate, waitReceipt, getBalance, call } from '../lib/vault.js';
import { prepareRoleTx, ROLE_NOTICE } from '../lib/roles-v2.js';
import { detectRoles, fmtAmount, tokenLabel, maxSpendable, parseTokenAmount, agentExpiry } from '../lib/roles-view.js';
import { formatUnits, isZeroAddress } from '../lib/units.js';
import { chainNow } from '../lib/v2view.js';
import { state, h, chain, rpcUrl, cs, errText, stepBox, ensureAccount, explorerLink, waitClick } from './core.js';
import { LABEL, v2Ready } from './core-v2.js';
import { ROLE_PLAIN, loadRoles, roleMetas, dailyTable, agentRows, dl, resetText } from './roles-common.js';

const balanceOf = async (vault, token) => (isZeroAddress(token)
  ? getBalance(rpcUrl(), vault)
  : BigInt(await call(rpcUrl(), token, '0x70a08231' + vault.slice(2).toLowerCase().padStart(64, '0'))));

/** The wallet's account right now (not the cached one): eth_accounts[0], or null. */
async function walletAccount() {
  const a = await wallet.provider().request({ method: 'eth_accounts' });
  return (a && a[0]) || null;
}

/** What the vault's roles are, for a wallet that holds none of them. */
function rolesSummary(roles) {
  return dl([
    ['Daily key', roles.daily.key ? cs(roles.daily.key) : 'none'],
    ['Agents', roles.agents.length ? roles.agents.map((a) => cs(a.agent)).join(', ') : 'none'],
    ['Sentinel', roles.sentinel ? cs(roles.sentinel) : 'none'],
  ]);
}

export function renderSpend(root, ctx) {
  root.append(h('h2', { text: 'Spend (daily key / agent)' }), h('div', { class: 'note warn', text: `Vex V2 is ${LABEL}.` }),
    h('p', { class: 'lead', text: 'For the daily key or an agent of a V2 vault: an ordinary wallet that the main key allowed to spend up to a limit per token per UTC day. No main kit is needed; your wallet signs and pays the gas.' }),
    h('div', { class: 'note warn', text: ROLE_NOTICE.all }));
  if (!v2Ready()) { root.append(h('div', { class: 'note warn', text: `V2 vaults are not deployed yet on ${chain().name}.` })); return; }

  const f = stepBox('VAULT', 'Wallet and vault', 'Connect the daily-key or agent wallet, enter the vault address, then Check.');
  const vaultIn = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… vault address', spellcheck: 'false', autocomplete: 'off' });
  if (state.session) vaultIn.value = cs(state.session.kit.vault);
  const check = h('button', { class: 'pill', type: 'button', text: 'Check' });
  const view = h('div');
  const form = h('div');
  f.body.append(h('label', { text: 'Vault address' }), vaultIn, h('div', { class: 'btns' }, check));
  f.box.classList.add('hot');
  root.append(f.box, view, form);

  let gen = 0; // bumps on every Check: an older form can no longer send
  const run = async (done = null) => {
    const my = ++gen;
    view.replaceChildren(); form.replaceChildren(); f.status('info', 'Reading the vault…');
    const account = await ensureAccount();
    const snap = await loadRoles(vaultIn.value);
    const metas = await roleMetas(snap.roles);
    if (my !== gen) return;
    f.status(done ? 'ok' : null, done);
    showRoles(view, snap, metas, account);
    const who = detectRoles(snap.roles, account);
    if (who.daily || who.agent) sendForm(form, snap, metas, account, who, () => my === gen, (text) => {
      run(text).catch((e) => f.status('bad', errText(e)));
      if (state.session && state.session.kit.vault.toLowerCase() === snap.vault.toLowerCase()) ctx.refreshVault().catch(() => {}); // balance in the bar
    });
  };
  check.addEventListener('click', () => run().catch((e) => f.status('bad', errText(e))));
  vaultIn.addEventListener('input', () => { gen += 1; view.replaceChildren(); form.replaceChildren(); });
}

function showRoles(view, snap, metas, account) {
  const { roles, readAt } = snap;
  const who = detectRoles(roles, account);
  const b = stepBox('ROLE', who.any ? `Your wallet is this vault's ${who.names.join(' and ')}` : 'Your wallet has no role in this vault');
  b.body.append(dl([['Your wallet', cs(account)], ['Vault', cs(snap.vault)], ['Read at block', `${Number(roles.block)} (chain time ${new Date(Number(roles.time) * 1000).toISOString()})`]]));
  if (roles.frozen) b.body.append(h('div', { class: 'note bad', text: 'Frozen by the sentinel — only the main key can unfreeze. Every spend is refused until then. Recovery still works.' }));
  if (!who.any) {
    b.body.append(h('div', { class: 'note bad', text: `${cs(account)} is not the daily key, an agent or the sentinel of this vault. Switch the wallet account and Check again.` }), rolesSummary(roles));
  }
  if (who.daily) {
    b.body.append(h('h3', { text: 'Daily key' }), h('div', { class: 'note warn', text: ROLE_PLAIN.daily }), dailyTable(roles, metas),
      h('p', { class: 'mono-l', text: resetText(roles) }));
  }
  if (who.agent) {
    const p = who.agent;
    b.body.append(h('h3', { text: 'Agent' }), h('div', { class: 'note warn', text: ROLE_PLAIN.agent }),
      dl(agentRows(p, roles, readAt, metas.get(p.token))), h('p', { class: 'mono-l', text: resetText(roles) }));
  }
  if (who.sentinel) {
    b.body.append(h('h3', { text: 'Sentinel' }), h('p', {}, 'This wallet can freeze the vault on the ', h('a', { href: '#sentinel', text: 'Sentinel' }), ' tab.'));
  }
  view.append(b.box);
}

function sendForm(parent, snap, metas, account, who, current, reload) {
  const { roles, vault, readAt } = snap;
  const f = stepBox('SEND', 'Send from the vault', 'The vault re-checks everything; this page refuses earlier and explains why.');
  const roleSel = h('select', {},
    who.daily ? h('option', { value: 'daily', text: 'as the daily key' }) : null,
    who.agent ? h('option', { value: 'agent', text: 'as the agent' }) : null);
  const tokenSel = h('select');
  const toIn = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… recipient', spellcheck: 'false', autocomplete: 'off' });
  const toSel = h('select');
  const amt = h('input', { type: 'text', inputmode: 'decimal', placeholder: '0.0' });
  const max = h('button', { class: 'pill ghost sm', type: 'button', text: 'Max' });
  const review = h('button', { class: 'pill', type: 'button', text: 'Review' });
  const hint = h('p', { class: 'mono-l' });
  const flow = h('div');
  f.body.append(h('label', { text: 'Role' }), roleSel, h('label', { text: 'Token' }), tokenSel, h('label', { text: 'Recipient' }), toIn, toSel,
    hint, h('label', { text: 'Amount' }), h('div', { class: 'row' }, amt, max), h('div', { class: 'btns' }, review));
  f.box.classList.add('hot');
  parent.append(f.box, flow);

  const role = () => roleSel.value;
  const tokens = () => (role() === 'daily' ? roles.daily.tokens.map((t) => ({ token: t.token, remaining: t.remaining })) : [{ token: who.agent.token, remaining: who.agent.remaining }]);
  const pick = () => tokens().find((t) => t.token === tokenSel.value);
  const sync = () => {
    tokenSel.replaceChildren(...tokens().map((t) => h('option', { value: t.token, text: `${tokenLabel(metas.get(t.token))} · ${fmtAmount(t.remaining, metas.get(t.token))} left today` })));
    const agent = role() === 'agent';
    toIn.hidden = agent; toSel.hidden = !agent;
    if (agent) toSel.replaceChildren(...who.agent.recipients.map((r) => h('option', { value: r, text: cs(r) })));
    hint.textContent = agent ? 'An agent can send only to the recipients the main key listed.' : '';
    if (agent) {
      const st = agentExpiry(who.agent.expiry, chainNow(Number(roles.time), readAt));
      if (st.expired || st.soon) f.status('bad', st.expired ? 'This agent has expired. The main key can renew it.' : 'This agent expires within 2 minutes: a spend now could land after that and revert, so it is refused. Ask the main key to renew it.');
      else f.status(null);
    } else f.status(null);
  };
  roleSel.addEventListener('change', sync);
  sync();
  if (roles.frozen) { f.status('bad', 'The vault is frozen: spends are refused until the main key unfreezes it.'); for (const el of f.body.querySelectorAll('input,select,button')) el.disabled = true; }

  max.addEventListener('click', async () => {
    try {
      const t = pick();
      const m = metas.get(t.token);
      if (m.decimals === null) throw new Error('The decimals of this token are unknown.');
      const bal = await balanceOf(vault, t.token);
      amt.value = formatUnits(maxSpendable(t.remaining, bal), m.decimals);
    } catch (e) { f.status('bad', errText(e)); }
  });

  review.addEventListener('click', async () => {
    const lock = (on) => { for (const el of f.body.querySelectorAll('input,select,button')) el.disabled = on; };
    lock(true);
    flow.replaceChildren();
    try {
      const t = pick();
      const m = metas.get(t.token);
      const amount = parseTokenAmount(amt.value, m);
      const to = role() === 'agent' ? toSel.value : toIn.value;
      const fmt = (v) => fmtAmount(v, m);
      const p = await prepareRoleTx({ rpc: rpcUrl(), vault, role: role(), from: account, token: t.token, to, amount, fmt });
      const done = await confirmAndSend(flow, p, m, current);
      if (done) reload(done); else lock(false);
    } catch (e) { f.status('bad', errText(e)); lock(false); }
  });
}

/**
 * Confirm box -> Send: the wallet's account must still be `from`, recheck() must pass, simulate, then the wallet
 * sends. Resolves with a success text, or null if cancelled or the outcome is unknown.
 */
async function confirmAndSend(parent, p, m, current) {
  const fmt = (v) => fmtAmount(v, m);
  const c = stepBox('CONFIRM', 'Check every line', 'Sent from your wallet as an ordinary transaction to the vault.');
  c.box.classList.add('confirm', 'hot');
  c.body.append(dl([
    ['Role', p.role === 'daily' ? 'Daily key (dailySpend)' : 'Agent (agentSpend)'],
    ['From wallet', cs(p.from)],
    ['Vault', cs(p.tx.to)],
    ['Send', fmt(p.amount)],
    ['Token', tokenLabel(m)],
    ['To', cs(p.to)],
    ['Left today after this', fmt(p.remainingAfter)],
    ['Network', `${chain().name} (chain ${state.chainId})`],
  ]));
  const send = h('button', { class: 'pill', type: 'button', text: 'Send transaction' });
  const cancel = h('button', { class: 'pill ghost', type: 'button', text: 'Cancel' });
  c.body.append(h('div', { class: 'btns' }, send, cancel));
  parent.append(c.box);
  for (;;) {
    const go = await Promise.race([waitClick(send).then(() => true), waitClick(cancel).then(() => false)]);
    if (!go) { c.status('info', 'Cancelled. Nothing was sent.'); send.disabled = true; cancel.disabled = true; return null; }
    send.disabled = true; cancel.disabled = true;
    let hash = null;
    try {
      if (!current() || !parent.isConnected) throw new Error('The vault or wallet was checked again meanwhile. Not sending; review again.');
      c.status('info', 'Re-checking the wallet account and the vault…');
      const fresh = await p.recheck({ from: await walletAccount() });
      c.status('info', 'Simulating…');
      await simulate(rpcUrl(), fresh.tx);
      c.status('info', 'Confirm the transaction in your wallet…');
      hash = await wallet.sendTransaction(state.chainId, fresh.tx);
      c.status('info', `Sent ${hash}. Waiting for the receipt…`);
      const r = await waitReceipt(rpcUrl(), hash);
      return `Sent ${fmt(fresh.amount)} to ${cs(fresh.to)}. Confirmed in block ${Number(r.blockNumber)} (transaction ${hash}). Left today: ${fmt(fresh.remainingAfter)}.`;
    } catch (e) {
      if (hash) { // sent: never offer a blind re-send
        c.status('bad', `${errText(e)} The transaction ${hash} was sent; check it, then Check the vault again before sending more.`);
        c.body.append(h('p', {}, 'Transaction: ', explorerLink('tx', hash)));
        return null;
      }
      c.status('bad', `${errText(e)} Nothing was sent.`);
      send.disabled = false; cancel.disabled = false;
      send.textContent = 'Try again';
    }
  }
}

