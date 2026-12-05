// Guardian screen: a guardian (an ordinary wallet) approves a proposed new main key for a V2 vault. The second
// distinct guardian approval of the same key starts the 48-hour recovery delay; the main key can cancel it.
import { encodeApproveRecovery } from '../lib/abi.js';
import { simulate } from '../lib/vault.js';
import { readVaultV2, readApprovals, isRegistered } from '../lib/vault-v2.js';
import { guardianIndex, guardiansEnabled, approvalSummary, parseKeyHash, shortHash, sourceLabel } from '../lib/v2view.js';
import { parseAddress } from '../lib/units.js';
import { state, h, chain, rpcUrl, cs, errText, stepBox, ensureAccount, sendAndWait, explorerLink } from './core.js';
import { LABEL, ECDSA_NOTE, v2Ready, vaultVersion, readV2Info, pendingStatus } from './core-v2.js';

/** Everything the screen shows and the reasons an approval would be refused. */
async function inspect(vault, hash, account) {
  const url = rpcUrl();
  if ((await vaultVersion(vault)) !== 2) throw new Error(`No V2 vault at ${vault} on ${chain().name}.`);
  const st = await readVaultV2(url, vault);
  const info = await readV2Info(vault);
  const idx = guardianIndex(st.guardians, account);
  const mask = await readApprovals(url, vault, st.guardianEpoch, hash, st.block);
  const registered = await isRegistered(url, st.mlDsaVerifier, hash, st.block);
  const sum = approvalSummary(mask);
  const refuse = [];
  if (!guardiansEnabled(st.guardians)) refuse.push('This vault has no guardians.');
  else if (idx < 0) refuse.push(`The connected wallet ${cs(account)} is not one of this vault's guardians.`);
  if (st.pending.eta !== 0n) refuse.push('A recovery proposal is already pending; approvals are refused until it is cancelled or finalized.');
  if (idx >= 0 && sum.approved[idx]) refuse.push('You already approved this key in the current round.');
  if (!registered) refuse.push('This key is not registered in the ML-DSA verifier yet. The vault owner makes and registers it on the Recovery tab under "Lost your keys? Recover with guardians", then sends you its hash.');
  if (hash === st.mainKeyHash) refuse.push('That key is already the vault\'s main key.');
  return { st, info, idx, sum, refuse };
}

function show(out, vault, hash, account, r) {
  const { st, info, idx, sum } = r;
  const rows = [
    ['Vault', cs(vault)],
    ['Proposed main key', hash],
    ['Your wallet', `${cs(account)}${idx >= 0 ? ` (guardian ${idx + 1})` : ' (not a guardian)'}`],
    ...st.guardians.map((g, i) => [`Guardian ${i + 1}`, `${cs(g)} · ${sum.approved[i] ? 'approved' : 'not yet'}`]),
    ['Approvals for this key', `${sum.count} of ${sum.needed} needed (this round)`],
  ];
  const ps = pendingStatus(info);
  if (ps.pending) rows.push(['Pending proposal', `${shortHash(st.pending.newMainKeyHash)} by ${sourceLabel(st.pending.source)}; ${ps.text}`]);
  out.replaceChildren(h('dl', {}, rows.flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { class: /^0x/.test(v) ? 'mono' : '', text: v })])));
}

export function renderGuardian(root) {
  root.append(h('h2', { text: 'Guardian' }), h('div', { class: 'note warn', text: `Keycove V2 is ${LABEL}.` }),
    h('p', { class: 'lead', text: 'For guardians of a V2 vault. Approve a new main key only if the vault owner asked you to, through a channel you trust, and the key hash below matches what they gave you.' }),
    h('div', { class: 'note warn', text: ECDSA_NOTE }));
  if (!v2Ready()) { root.append(h('div', { class: 'note warn', text: `V2 vaults are not deployed yet on ${chain().name}.` })); return; }

  const f = stepBox('APPROVE', 'Approve a new main key', 'Connect the guardian wallet, then enter the vault and the new main key hash.');
  const vaultIn = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… vault address', spellcheck: 'false', autocomplete: 'off' });
  const hashIn = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… new main key hash (64 hex)', spellcheck: 'false', autocomplete: 'off' });
  if (state.session) vaultIn.value = cs(state.session.kit.vault);
  const check = h('button', { class: 'pill ghost', type: 'button', text: 'Check' });
  const approve = h('button', { class: 'pill', type: 'button', text: 'Approve from my wallet', disabled: true });
  const out = h('div');
  f.body.append(h('label', { text: 'Vault address' }), vaultIn, h('label', { text: 'New main key hash' }), hashIn, out, h('div', { class: 'btns' }, check, approve));
  root.append(f.box);

  let ready = null; // { vault, hash, account } once checked with nothing refused
  const run = async () => {
    ready = null;
    approve.disabled = true;
    const vault = parseAddress(vaultIn.value, 'Vault address');
    const hash = parseKeyHash(hashIn.value);
    const account = await ensureAccount();
    const r = await inspect(vault, hash, account);
    show(out, vault, hash, account, r);
    if (r.refuse.length) { f.status('bad', r.refuse.join(' ')); return; }
    f.status('info', r.sum.count === 1
      ? 'One guardian has approved. Your approval would be the second: it starts the 48-hour recovery delay.'
      : 'Your approval would be the first of two needed.');
    ready = { vault, hash, account };
    approve.disabled = false;
  };
  check.addEventListener('click', () => run().catch((e) => f.status('bad', errText(e))));
  for (const el of [vaultIn, hashIn]) el.addEventListener('input', () => { ready = null; approve.disabled = true; });
  approve.addEventListener('click', async () => {
    if (!ready) return;
    approve.disabled = true;
    const { vault, hash } = ready;
    try {
      const from = await ensureAccount();
      if (from.toLowerCase() !== ready.account.toLowerCase()) throw new Error('The wallet account changed. Check again.');
      const tx = { to: vault, data: encodeApproveRecovery(hash) };
      f.status('info', 'Simulating…');
      await simulate(rpcUrl(), { from, ...tx });
      const { hash: txh } = await sendAndWait(tx, f);
      f.body.append(h('p', {}, 'Transaction: ', explorerLink('tx', txh)));
      const r = await inspect(vault, hash, from);
      show(out, vault, hash, from, r);
      f.status('ok', r.st.pending.eta !== 0n
        ? 'Approved. Two guardians agree: the 48-hour recovery delay has started. The owner\'s main key can still cancel it.'
        : 'Approved. One more guardian must approve the same key.');
      ready = null;
    } catch (e) { f.status('bad', errText(e)); approve.disabled = false; }
  });
}
