// Sentinel screen: the sentinel of a V2 vault (an ordinary wallet) freezes it in an emergency. Freezing stops every
// outgoing transfer until the main key signs Unfreeze; recovery still works. No main kit needed.
import * as wallet from '../lib/wallet.js';
import { simulate, waitReceipt } from '../lib/vault.js';
import { prepareRoleTx } from '../lib/roles-v2.js';
import { detectRoles } from '../lib/roles-view.js';
import { state, h, chain, rpcUrl, cs, errText, stepBox, ensureAccount, explorerLink, waitClick } from './core.js';
import { LABEL, v2Ready } from './core-v2.js';
import { ROLE_PLAIN, loadRoles, dl } from './roles-common.js';

export const FREEZE_EFFECT = 'Freezing stops every outgoing transfer from the vault — main-key withdrawals and Migrate, the daily key '
  + 'and every agent — until the main key signs Unfreeze. The sentinel cannot undo it. Recovery still works (recovery key and '
  + 'guardians), and the main key can still change settings.';

export function renderSentinel(root, ctx) {
  root.append(h('h2', { text: 'Sentinel' }), h('div', { class: 'note warn', text: `Vex V2 is ${LABEL}.` }),
    h('p', { class: 'lead', text: 'For the sentinel of a V2 vault: an ordinary wallet that can freeze the vault in an emergency (for example when you suspect a daily-key or agent wallet was stolen). It cannot move funds. Freezing does not help against a stolen main key: the main key can sign Unfreeze.' }),
    h('div', { class: 'note warn', text: ROLE_PLAIN.sentinel }));
  if (!v2Ready()) { root.append(h('div', { class: 'note warn', text: `V2 vaults are not deployed yet on ${chain().name}.` })); return; }

  const f = stepBox('FREEZE', 'Freeze a vault', 'Connect the sentinel wallet, enter the vault address, then Check.');
  const vaultIn = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… vault address', spellcheck: 'false', autocomplete: 'off' });
  if (state.session) vaultIn.value = cs(state.session.kit.vault);
  const check = h('button', { class: 'pill ghost', type: 'button', text: 'Check' });
  const freeze = h('button', { class: 'pill danger', type: 'button', text: 'Freeze…', disabled: true });
  const out = h('div');
  const flow = h('div');
  f.body.append(h('label', { text: 'Vault address' }), vaultIn, out, h('div', { class: 'btns' }, check, freeze));
  f.box.classList.add('hot');
  root.append(f.box, flow);

  let ready = null; // { vault, account } once checked: the wallet is the sentinel and the vault is not frozen
  const run = async (done = null) => {
    ready = null;
    freeze.disabled = true;
    flow.replaceChildren();
    f.status('info', 'Reading the vault…');
    const account = await ensureAccount();
    const { vault, roles } = await loadRoles(vaultIn.value);
    const who = detectRoles(roles, account);
    out.replaceChildren(dl([
      ['Vault', cs(vault)],
      ['Sentinel', roles.sentinel ? cs(roles.sentinel) : 'none (the main key can set one)'],
      ['Your wallet', `${cs(account)}${who.sentinel ? ' (the sentinel)' : ' (not the sentinel)'}`],
      ['Status', roles.frozen ? 'FROZEN' : 'not frozen'],
    ]));
    if (roles.frozen) { f.status(done ? 'ok' : 'info', `${done ? `${done} ` : ''}The vault is frozen. Only the main key can unfreeze it. Recovery still works.`); return; }
    if (!roles.sentinel) { f.status('bad', 'This vault has no sentinel.'); return; }
    if (!who.sentinel) { f.status('bad', `${cs(account)} is not this vault's sentinel. Switch the wallet account and Check again.`); return; }
    f.status(null);
    ready = { vault, account };
    freeze.disabled = false;
  };
  check.addEventListener('click', () => run().catch((e) => f.status('bad', errText(e))));
  vaultIn.addEventListener('input', () => { ready = null; freeze.disabled = true; out.replaceChildren(); flow.replaceChildren(); });
  freeze.addEventListener('click', async () => {
    if (!ready) return;
    freeze.disabled = true; check.disabled = true;
    const r = ready;
    try {
      const done = await confirmFreeze(flow, r, () => ready === r);
      if (done) {
        await run(done);
        if (state.session && state.session.kit.vault.toLowerCase() === r.vault.toLowerCase()) ctx.refreshVault().catch(() => {}); // frozen banner now
      }
      else if (ready === r) freeze.disabled = false;
    } catch (e) { f.status('bad', errText(e)); } finally { check.disabled = false; }
  });
}

/** Explicit confirmation, then: wallet account still the sentinel, recheck(), simulate, send. Resolves text or null. */
async function confirmFreeze(parent, { vault, account }, current) {
  const c = stepBox('CONFIRM', 'Freeze this vault?', FREEZE_EFFECT);
  c.box.classList.add('confirm', 'hot');
  c.body.append(dl([['Vault', cs(vault)], ['Sentinel wallet', cs(account)], ['Network', `${chain().name} (chain ${state.chainId})`]]));
  const yes = h('button', { class: 'pill danger', type: 'button', text: 'Freeze the vault' });
  const no = h('button', { class: 'pill ghost', type: 'button', text: 'Cancel' });
  c.body.append(h('div', { class: 'btns' }, yes, no));
  parent.append(c.box);
  const go = await Promise.race([waitClick(yes).then(() => true), waitClick(no).then(() => false)]);
  yes.disabled = true; no.disabled = true;
  if (!go) { c.status('info', 'Cancelled. Nothing was sent.'); return null; }
  let hash = null;
  try {
    if (!current() || !parent.isConnected) throw new Error('The vault or wallet was checked again meanwhile. Not sending.');
    c.status('info', 'Re-checking the wallet account and the vault…');
    const p = await prepareRoleTx({ rpc: rpcUrl(), vault, role: 'sentinel', from: account });
    const acct = await wallet.provider().request({ method: 'eth_accounts' });
    const fresh = await p.recheck({ from: (acct && acct[0]) || null });
    if (fresh.alreadyFrozen) return 'Already frozen; nothing was sent.';
    c.status('info', 'Simulating…');
    await simulate(rpcUrl(), fresh.tx);
    c.status('info', 'Confirm the transaction in your wallet…');
    hash = await wallet.sendTransaction(state.chainId, fresh.tx);
    c.status('info', `Sent ${hash}. Waiting for the receipt…`);
    const r = await waitReceipt(rpcUrl(), hash);
    return `Frozen in block ${Number(r.blockNumber)} (transaction ${hash}).`;
  } catch (e) {
    c.status('bad', hash ? `${errText(e)} The transaction ${hash} was sent; Check the vault again.` : `${errText(e)} Nothing was sent.`);
    if (hash) c.body.append(h('p', {}, 'Transaction: ', explorerLink('tx', hash)));
    return null;
  }
}
