// Settings > daily key, agents, sentinel, unfreeze (main kit open), and the Unfreeze screen the frozen banner links
// to. Every change is one main-key action through runActionV2 (confirm -> sign -> checks -> simulate -> send).
import { KIND_V2 } from '../lib/abi.js';
import { checkMainKeyPolicy, ROLE_NOTICE, ETH, MAX_DAILY_TOKENS } from '../lib/roles-v2.js';
import { dailyLimitFields, fmtAmount, tokenLabel } from '../lib/roles-view.js';
import { parseAddress, formatUnits, isZeroAddress } from '../lib/units.js';
import { state, emit, h, cs, errText, stepBox, waitClick } from './core.js';
import { isV2, runActionV2, readV2Info } from './core-v2.js';
import { ROLE_PLAIN, loadRoles, roleMetas, tokenPicker, dailyTable, dl, resetText } from './roles-common.js';
import { agentsBox } from './agents.js';
import { FREEZE_EFFECT } from './sentinel.js';

export const FROZEN_TEXT = 'Frozen by the sentinel — only the main key can unfreeze. Recovery still works.';

/** Daily key, Agents, Sentinel (and Unfreeze when frozen) for the open vault; re-read after every change. */
export function renderRoleSettings(root, ctx) {
  const s = state.session;
  const vault = s.kit.vault;
  root.append(h('h2', { class: 'sub', text: 'Daily key, agents and sentinel' }),
    h('div', { class: 'note warn', text: `${ROLE_NOTICE.all} Limits are per token per UTC day (00:00 UTC, chain time): around midnight UTC up to twice a limit can be spent within minutes.` }));
  const panel = h('div');
  const flow = h('div');
  root.append(panel, flow);
  const fctx = { ...ctx, vault };
  let busy = false;

  const load = async () => {
    const snap = await loadRoles(vault);
    const metas = await roleMetas(snap.roles);
    if (!panel.isConnected) return; // the screen was left meanwhile
    const start = (fn) => {
      if (busy) return;
      busy = true;
      for (const b of panel.querySelectorAll('button')) b.disabled = true;
      flow.replaceChildren();
      fn(flow, fctx)
        .catch((e) => flow.append(h('div', { class: 'note bad', text: errText(e) })))
        .finally(async () => {
          busy = false;
          try { await ctx.refreshVault(); } catch { /* the bar shows its own error */ }
          load().catch((e) => panel.replaceChildren(h('div', { class: 'note bad', text: errText(e) })));
        });
    };
    const boxes = [];
    if (snap.roles.frozen) boxes.push(unfreezeBox(start, snap.roles.sentinel));
    boxes.push(dailyBox(snap, metas, start), agentsBox({ ...snap, metas }, start), sentinelBox(snap, start));
    panel.replaceChildren(...boxes);
  };
  panel.append(h('p', { class: 'mono-l', text: 'Reading the roles…' }));
  load().catch((e) => panel.replaceChildren(h('div', { class: 'note bad', text: errText(e) })));
}

function button(text, cls, onclick) {
  return h('button', { class: `pill ${cls}`.trim(), type: 'button', text, onclick });
}

// ----------------------------------------------------------------- daily key

function dailyBox({ roles }, metas, start) {
  const b = stepBox('DAILY KEY', 'Daily key', `Off by default. One ordinary wallet that may spend up to ${MAX_DAILY_TOKENS} tokens, each with its own limit per UTC day, without the main key.`);
  b.body.append(h('div', { class: 'note warn', text: ROLE_PLAIN.daily }));
  if (!roles.daily.key) b.body.append(h('p', { class: 'mono-l', text: 'Off: this vault has no daily key.' }));
  else b.body.append(dl([['Daily key', cs(roles.daily.key)]]), dailyTable(roles, metas), h('p', { class: 'mono-l', text: resetText(roles) }));
  const btns = h('div', { class: 'btns' }, button(roles.daily.key ? 'Change daily key or limits' : 'Set a daily key', '', () => start((f, c) => dailyFlow(f, c, roles, metas))));
  if (roles.daily.key) btns.append(button('Disable daily key', 'danger', () => start((f) => disableDaily(f, roles))));
  b.body.append(btns);
  return b.box;
}

async function dailyFlow(parent, ctx, roles0, metas) {
  const vault = ctx.vault;
  const f = stepBox('DAILY KEY', roles0.daily.key ? 'Change the daily key or its limits' : 'Set a daily key',
    'The wallet address, and one limit per token (amounts in token units, per UTC day).');
  const keyIn = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… daily-key wallet', spellcheck: 'false', autocomplete: 'off' });
  if (roles0.daily.key) keyIn.value = cs(roles0.daily.key);
  const rowsEl = h('div');
  const rows = [];
  const addRow = (token = ETH, limit = null) => {
    if (rows.length >= MAX_DAILY_TOKENS) return;
    const pick = tokenPicker(vault, `Token ${rows.length + 1}`);
    pick.set(token);
    const m = metas.get(token);
    const amt = h('input', { type: 'text', inputmode: 'decimal', placeholder: 'limit per day', value: limit !== null && m && m.decimals !== null ? formatUnits(limit, m.decimals) : '' });
    const row = { pick, amt, el: null };
    const del = button('Remove', 'ghost sm', () => { rows.splice(rows.indexOf(row), 1); row.el.remove(); });
    row.el = h('div', { class: 'tokrow' }, pick.el, h('label', { text: 'Limit per UTC day' }), h('div', { class: 'row' }, amt, del));
    rows.push(row);
    rowsEl.append(row.el);
  };
  if (roles0.daily.tokens.length) for (const t of roles0.daily.tokens) addRow(t.token, t.limit); else addRow();
  const add = button('Add token', 'ghost sm', () => addRow());
  const review = button('Review', '', null);
  f.body.append(h('label', { text: 'Daily-key wallet' }), keyIn, rowsEl, h('div', { class: 'btns' }, add, review));
  f.box.classList.add('hot');
  parent.append(f.box);
  let fields; let ms; let roles;
  for (;;) {
    await waitClick(review);
    try {
      const key = parseAddress(keyIn.value, 'Daily-key wallet').toLowerCase();
      if (isZeroAddress(key)) throw new Error('Use "Disable daily key" to turn it off.');
      ms = [];
      for (const r of rows) ms.push(await r.pick.get());
      const { tokens, limits } = dailyLimitFields(rows.map((r, i) => ({ meta: ms[i], amount: r.amt.value })));
      fields = { key, tokens, limits };
      ({ roles } = await loadRoles(vault));
      checkMainKeyPolicy(KIND_V2.SetDailyKey, fields, { vault, roles });
      break;
    } catch (e) { f.status('bad', errText(e)); }
  }
  for (const el of f.body.querySelectorAll('input,select,button')) el.disabled = true;
  f.status(null);
  const same = roles.daily.key === fields.key;
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.SetDailyKey, fields,
    rows: [
      ['Action', roles.daily.key ? 'Change the daily key and its limits' : 'Set a daily key'],
      ['Daily-key wallet', cs(fields.key)],
      ...fields.tokens.map((t, i) => [`Limit: ${tokenLabel(ms[i])}`, `${fmtAmount(fields.limits[i], ms[i])} per UTC day`]),
      ['Tokens not listed', 'cannot be spent by the daily key'],
      ['Spent today', same ? 'kept (same wallet)' : 'starts at zero (new wallet)'],
      ['Note', 'An ordinary wallet: if stolen, it can spend up to these limits per day until the main key changes or disables it.'],
    ],
  });
  if (receipt) parent.append(h('div', { class: 'note ok', text: 'Daily key set.' }));
  return receipt;
}

async function disableDaily(parent, roles) {
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.SetDailyKey, fields: { key: ETH, tokens: [], limits: [] },
    rows: [['Action', 'Disable the daily key'], ['Daily key now', cs(roles.daily.key)], ['Then', 'No wallet can spend without the main key, except agents']],
  });
  if (receipt) parent.append(h('div', { class: 'note ok', text: 'Daily key disabled.' }));
  return receipt;
}

// ----------------------------------------------------------------- sentinel

function sentinelBox({ roles }, start) {
  const b = stepBox('SENTINEL', 'Sentinel', 'One ordinary wallet that can freeze the vault in an emergency. Only the main key can unfreeze.');
  b.body.append(h('div', { class: 'note warn', text: ROLE_PLAIN.sentinel }));
  b.body.append(dl([['Sentinel', roles.sentinel ? cs(roles.sentinel) : 'none'], ['Status', roles.frozen ? 'FROZEN' : 'not frozen']]));
  const btns = h('div', { class: 'btns' }, button(roles.sentinel ? 'Change sentinel' : 'Set a sentinel', '', () => start((f, c) => sentinelFlow(f, c, roles))));
  if (roles.sentinel) btns.append(button('Disable sentinel', 'danger', () => start((f) => setSentinel(f, ETH, roles))));
  b.body.append(btns);
  return b.box;
}

async function sentinelFlow(parent, ctx, roles) {
  const f = stepBox('SENTINEL', roles.sentinel ? 'Change the sentinel' : 'Set a sentinel', FREEZE_EFFECT);
  const inp = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… sentinel wallet', spellcheck: 'false', autocomplete: 'off' });
  const review = button('Review', '', null);
  f.body.append(h('label', { text: 'Sentinel wallet' }), inp, h('div', { class: 'btns' }, review));
  f.box.classList.add('hot');
  parent.append(f.box);
  let addr;
  for (;;) {
    await waitClick(review);
    try {
      addr = parseAddress(inp.value, 'Sentinel wallet').toLowerCase();
      if (isZeroAddress(addr)) throw new Error('Use "Disable sentinel" to remove it.');
      checkMainKeyPolicy(KIND_V2.SetSentinel, { sentinel: addr }, { vault: ctx.vault, roles });
      break;
    } catch (e) { f.status('bad', errText(e)); }
  }
  for (const el of f.body.querySelectorAll('input,button')) el.disabled = true;
  f.status(null);
  return setSentinel(parent, addr, roles);
}

async function setSentinel(parent, addr, roles) {
  const off = isZeroAddress(addr);
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.SetSentinel, fields: { sentinel: addr },
    rows: [
      ['Action', off ? 'Disable the sentinel' : 'Set the sentinel'],
      ...(off ? [['Sentinel now', cs(roles.sentinel)]] : [['Sentinel wallet', cs(addr)]]),
      ['Note', off ? 'Nobody can freeze the vault afterwards.' : 'An ordinary wallet: if stolen, it can freeze the vault (not move funds), and freeze it again after every Unfreeze until the main key replaces or disables it.'],
    ],
  });
  if (receipt) parent.append(h('div', { class: 'note ok', text: off ? 'Sentinel disabled.' : 'Sentinel set.' }));
  return receipt;
}

// ----------------------------------------------------------------- unfreeze

function unfreezeBox(start, sentinel) {
  const b = stepBox('FROZEN', 'The vault is frozen', `${FROZEN_TEXT} Until then every outgoing transfer is refused: main-key withdrawals and Migrate, the daily key and all agents.`);
  b.box.classList.add('hot');
  b.body.append(h('p', { class: 'lead', text: sentinelSuspectText(sentinel) }));
  b.body.append(h('div', { class: 'btns' }, button('Unfreeze', '', () => start((f) => unfreezeFlow(f, sentinel)))));
  return b.box;
}

/** Names the sentinel and what to do first when it (not another role) is the suspect. */
function sentinelSuspectText(sentinel) {
  const who = sentinel ? `The sentinel is ${cs(sentinel)}.` : 'This vault has no sentinel now.';
  return `${who} If it froze because a daily-key or agent wallet was stolen, revoke or replace that role first. `
    + 'If the sentinel itself is suspect, replace or disable the sentinel (Change sentinel / Disable sentinel) before Unfreeze: '
    + 'a stolen sentinel can freeze again after every Unfreeze.';
}

async function unfreezeFlow(parent, sentinel) {
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.Unfreeze, fields: {},
    rows: [['Action', 'Unfreeze the vault'], ['Then', 'Withdrawals, Migrate, the daily key and agents work again'],
      ['Sentinel', sentinel ? cs(sentinel) : 'none'],
      ['Before you do', 'Revoke or replace a stolen daily-key or agent wallet first; if the sentinel itself is suspect, replace or disable it first (it can freeze again)']],
  });
  if (receipt) parent.append(h('div', { class: 'note ok', text: 'Vault unfrozen.' }));
  return receipt;
}

/** The Unfreeze screen (from the frozen banner): one main-key action, Unfreeze. */
export function renderUnfreeze(root, ctx) {
  const s = state.session;
  root.append(h('h2', { text: 'Unfreeze' }), h('p', { class: 'lead', text: FROZEN_TEXT }));
  if (!isV2(s)) { root.append(h('div', { class: 'note bad', text: 'Open a V2 vault with its main kit first.' })); return; }
  if (s.retired) { root.append(h('div', { class: 'note bad', text: s.retired })); return; }
  (async () => {
    s.info = await readV2Info(s.kit.vault);
    emit();
    if (!s.info.frozen) { root.append(h('div', { class: 'note ok', text: 'The vault is not frozen.' })); return; }
    const { roles } = await loadRoles(s.kit.vault);
    root.append(h('p', { class: 'lead' }, `${sentinelSuspectText(roles.sentinel)} Both are done in `, h('a', { href: '#settings', text: 'Settings' }), '.'));
    if (await unfreezeFlow(root, roles.sentinel)) await ctx.refreshVault();
  })().catch((e) => root.append(h('div', { class: 'note bad', text: errText(e) })));
}
