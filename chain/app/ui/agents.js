// Settings > Agents (main kit open): list the vault's agents (token, recipients, daily limit, expiry, today's spent and
// remaining, expired badge) and add / replace / revoke them. Each change is one main-key action through runActionV2.
import { KIND_V2 } from '../lib/abi.js';
import { checkMainKeyPolicy, MAX_AGENTS, EXPIRY_MARGIN } from '../lib/roles-v2.js';
import { parseRecipients, parseTokenAmount, expiryFrom, fmtAmount, tokenLabel } from '../lib/roles-view.js';
import { parseAddress, formatUnits } from '../lib/units.js';
import { formatDuration } from '../lib/v2view.js';
import { h, cs, errText, stepBox, waitClick } from './core.js';
import { runActionV2 } from './core-v2.js';
import { ROLE_PLAIN, tokenPicker, agentRows, dl, loadRoles } from './roles-common.js';

/** The Agents box: one entry per agent with Replace / Revoke, and Add agent. `start(fn)` runs a flow. */
export function agentsBox({ roles, readAt, metas }, start) {
  const b = stepBox('AGENTS', 'Agents', `Up to ${MAX_AGENTS} wallets, each allowed one token, a list of recipients and a daily limit, until an expiry date.`);
  b.body.append(h('div', { class: 'note warn', text: ROLE_PLAIN.agent }));
  if (!roles.agents.length) b.body.append(h('p', { class: 'mono-l', text: 'No agents.' }));
  for (const p of roles.agents) {
    const replace = h('button', { class: 'pill ghost sm', type: 'button', text: 'Replace' });
    const revoke = h('button', { class: 'pill danger sm', type: 'button', text: 'Revoke' });
    replace.addEventListener('click', () => start((flow, ctx) => agentFlow(flow, ctx, p, metas.get(p.token))));
    revoke.addEventListener('click', () => start((flow, ctx) => revokeFlow(flow, ctx, p, metas.get(p.token))));
    b.body.append(h('div', { class: 'agent' }, dl(agentRows(p, roles, readAt, metas.get(p.token))), h('div', { class: 'btns' }, replace, revoke)));
  }
  const add = h('button', { class: 'pill', type: 'button', text: 'Add agent' });
  if (roles.agents.length >= MAX_AGENTS) {
    add.disabled = true;
    b.body.append(h('p', { class: 'mono-l', text: `This vault has ${MAX_AGENTS} agents, the most allowed. Revoke one to add another.` }));
  }
  add.addEventListener('click', () => start((flow, ctx) => agentFlow(flow, ctx, null, null)));
  b.body.append(h('div', { class: 'btns' }, add));
  return b.box;
}

/** Add (existing = null) or replace an agent: form -> checks at a fresh block -> runActionV2(SetAgent). */
async function agentFlow(parent, ctx, existing, meta) {
  const vault = ctx.vault;
  const f = stepBox('AGENT', existing ? 'Replace an agent\'s policy' : 'Add an agent',
    'The agent can send only this token, only to these recipients, up to the daily limit, until the expiry.');
  const agentIn = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… agent wallet', spellcheck: 'false', autocomplete: 'off' });
  const tok = tokenPicker(vault, 'Token the agent may spend');
  const recIn = h('textarea', { rows: 3, class: 'mono-in', placeholder: '0x… one recipient per line (1 to 8)', spellcheck: 'false' });
  const limitIn = h('input', { type: 'text', inputmode: 'decimal', placeholder: '0.0' });
  const validIn = h('input', { type: 'text', inputmode: 'numeric', value: '30' });
  const unit = h('select', {}, h('option', { value: 'days', text: 'days' }), h('option', { value: 'hours', text: 'hours' }));
  const review = h('button', { class: 'pill', type: 'button', text: 'Review' });
  if (existing) {
    agentIn.value = cs(existing.agent);
    agentIn.disabled = true;
    tok.set(existing.token);
    recIn.value = existing.recipients.map(cs).join('\n');
    if (meta && meta.decimals !== null) limitIn.value = formatUnits(existing.dailyLimit, meta.decimals);
  }
  f.body.append(h('label', { text: 'Agent wallet' }), agentIn, tok.el, h('label', { text: 'Recipients' }), recIn,
    h('label', { text: 'Daily limit (in token units)' }), limitIn,
    h('label', { text: 'Valid for (from the chain time when you review)' }), h('div', { class: 'row' }, validIn, unit),
    h('div', { class: 'btns' }, review));
  f.box.classList.add('hot');
  parent.append(f.box);
  let fields; let m; let roles;
  for (;;) {
    await waitClick(review);
    try {
      const agent = parseAddress(agentIn.value, 'Agent wallet').toLowerCase();
      m = await tok.get();
      const recipients = parseRecipients(recIn.value, vault);
      const dailyLimit = parseTokenAmount(limitIn.value, m, 'Daily limit');
      ({ roles } = await loadRoles(vault));
      const expiry = expiryFrom(roles.time, validIn.value, unit.value);
      fields = { agent, token: m.token, recipients, dailyLimit, expiry };
      checkMainKeyPolicy(KIND_V2.SetAgent, fields, { vault, roles });
      break;
    } catch (e) { f.status('bad', errText(e)); }
  }
  for (const el of f.body.querySelectorAll('input,select,textarea,button')) el.disabled = true;
  f.status(null);
  const same = roles.agents.some((a) => a.agent === fields.agent);
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.SetAgent, fields,
    rows: [
      ['Action', same ? 'Replace this agent\'s policy' : 'Add an agent'],
      ['Agent wallet', cs(fields.agent)],
      ['Token', tokenLabel(m)],
      ...fields.recipients.map((r, i) => [`Recipient ${i + 1}`, cs(r)]),
      ['Daily limit', `${fmtAmount(fields.dailyLimit, m)} per UTC day`],
      ['Expires', `${new Date(Number(fields.expiry) * 1000).toISOString()} (chain time, in ${formatDuration(Number(fields.expiry - roles.time))})`],
      ['Spent today', same ? 'kept (same agent wallet)' : 'starts at zero (new agent wallet)'],
      ['Note', `An ordinary wallet: if stolen, it can spend up to this limit per day until revoked or expired. The expiry must stay more than ${EXPIRY_MARGIN / 60n} min ahead of the chain time when this is signed.`],
    ],
  });
  if (receipt) parent.append(h('div', { class: 'note ok', text: same ? 'Agent policy replaced.' : 'Agent added.' }));
  return receipt;
}

/** Revoke an agent: runActionV2(RevokeAgent). */
async function revokeFlow(parent, ctx, p, m) {
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.RevokeAgent, fields: { agent: p.agent },
    rows: [['Action', 'Revoke an agent'], ['Agent wallet', cs(p.agent)], ['Token', tokenLabel(m)], ['Then', 'This wallet can no longer spend from the vault']],
  });
  if (receipt) parent.append(h('div', { class: 'note ok', text: `Agent ${cs(p.agent)} revoked.` }));
  return receipt;
}
