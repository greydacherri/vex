// Open vault: paste/upload a VX1 kit + password, validate, derive, compare with the vault on-chain.
import { openKit, KitFormatError, KitPasswordError, OLD_KIT_MESSAGE } from '../lib/kit.js';
import { validateKit, kitRole, hexToBytes, bytesToHex } from '../lib/signer.js';
import { readVaultV2 } from '../lib/vault-v2.js';
import { shortHash, sourceLabel } from '../lib/v2view.js';
import { v2Session, vaultVersion, v2Ready } from './core-v2.js';
import { finishCreateV2 } from './create-v2.js';
import { readVault, hasCode, isKeyUsed } from '../lib/vault.js';
import { state, emit, h, chain, rpcUrl, cs, errText, stepBox, progressBar, deriveInWorker, deployVault, waitClick, STALE_KIT, isStaleKit } from './core.js';

export function renderOpen(root, ctx) {
  const c = chain();
  root.append(h('h2', { text: 'Open a vault' }),
    h('p', { class: 'lead', text: `Load your key kit for ${c.name}: the main-key kit for a V2 vault, or the key kit of a stage-1 vault. The vault type is read on-chain. The kit is decrypted only in this page.` }));
  if (!c.factory) root.append(h('div', { class: 'note warn', text: `Not deployed yet on ${c.name}. Pick another network.` }));

  const s = stepBox('KIT', 'Key kit and password');
  const ta = h('textarea', { placeholder: 'VX1.600000.…', spellcheck: 'false', autocomplete: 'off' });
  const file = h('input', { type: 'file', accept: '.txt,text/plain' });
  const pw = h('input', { type: 'password', autocomplete: 'current-password' });
  const go = h('button', { class: 'pill', type: 'submit', text: 'Open vault' });
  const bar = progressBar();
  bar.el.hidden = true;
  file.addEventListener('change', async () => { if (file.files[0]) ta.value = (await file.files[0].text()).trim(); });
  const form = h('form', {}, h('label', { text: 'Kit file' }), file, h('label', { text: 'or paste the kit' }), ta,
    h('label', { text: 'Password' }), pw, bar.el, h('div', { class: 'btns' }, go));
  s.body.append(form);
  root.append(s.box);
  if (state.session) s.status('info', `A vault is open (${cs(state.session.kit.vault)}). Opening another replaces it.`);

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    go.disabled = true;
    try {
      await open(ta.value, pw.value, s, bar, root);
      pw.value = '';
      await ctx.refreshVault();
      // A retired kit stays on this screen so the reason set in the kit box stays visible (re-rendering would wipe it).
      if (!state.session.retired) ctx.go('withdraw');
    } catch (e) {
      s.status('bad', errText(e));
    } finally {
      go.disabled = false;
      bar.el.hidden = true;
    }
  });
}

async function open(text, password, s, bar, root) {
  const chainId = state.chainId;
  const url = rpcUrl();
  s.status('info', 'Decrypting…');
  let kit;
  try {
    kit = await openKit(text, password);
  } catch (e) {
    if (e instanceof KitPasswordError) throw new Error('Wrong password, or the kit was altered.');
    if (e instanceof KitFormatError) throw new Error(e.message === OLD_KIT_MESSAGE ? e.message : 'This is not a valid VX1 key kit (truncated or altered?).');
    throw e;
  }
  // The vault's version is read on-chain; the kit must be the matching kind (validateKit names both on a mismatch).
  const role = kitRole(kit);
  if (role === 'recovery') {
    throw new Error('This is a V2 recovery-key kit. It cannot spend: open the vault with its MAIN-key kit, or use this kit on the Recovery tab.');
  }
  validateKit(kit, role === 'main' ? { chainId, version: 2, role: 'main' } : { chainId, version: 1 });
  s.status('info', 'Reading the vault…');
  const version = await vaultVersion(kit.vault);
  if (version === 2 || (version === 0 && role === 'main')) {
    validateKit(kit, { chainId, version: 2, role: 'main' });
    return openV2(kit, text, password, s, root, version === 0);
  }
  validateKit(kit, { chainId, version: 1 });

  s.status('info', 'Deriving the key…');
  bar.el.hidden = false;
  const key = await deriveInWorker(hexToBytes(kit.seed, 32), bar.set);
  if (state.chainId !== chainId) throw new Error('Network changed while opening.');

  if (!(await hasCode(url, kit.vault))) {
    // Kit saved but deploy never happened (or failed): offer to finish it.
    const d = stepBox('DEPLOY', 'This vault is not deployed yet', `No contract at ${cs(kit.vault)} on ${chain().name}. Deploy it now with your wallet?`);
    const b = h('button', { class: 'pill', type: 'button', text: 'Deploy vault' });
    d.body.append(h('div', { class: 'btns' }, b));
    root.append(d.box);
    s.status('warn', 'Vault not deployed. See below.');
    for (;;) {
      await waitClick(b);
      b.disabled = true;
      try { await deployVault(kit.vault, key, d); break; } catch (e) { d.status('bad', errText(e)); b.disabled = false; }
    }
    d.status('ok', 'Deployed.');
  }

  const st = await readVault(url, kit.vault);
  let retired = null;
  if (bytesToHex(st.pubSeed) !== bytesToHex(key.pubSeed) || bytesToHex(st.root) !== bytesToHex(key.root)) {
    if (await isKeyUsed(url, kit.vault, key.pubSeed, key.root)) {
      retired = 'This kit is retired: the vault rotated to a newer key. Open the newest kit to spend. This kit can no longer sign.';
    } else {
      throw new Error('This kit does not belong to the vault at its address. Refusing to use it.');
    }
  }
  state.session = { kit, key, password, sealed: text.trim(), retired, info: null };
  emit();
  if (retired) s.status('bad', retired);
  else if (isStaleKit(kit, st.highestUsed)) s.status('bad', STALE_KIT(st.highestUsed, kit.nextLeaf));
  else s.status('ok', 'Vault opened.');
}

/** Open a V2 vault with its main kit (finishing an interrupted create first if no contract is there yet). */
async function openV2(kit, text, password, s, root, notDeployed) {
  const chainId = state.chainId;
  if (!v2Ready()) throw new Error(`V2 vaults are not deployed on ${chain().name}.`);
  const sess = v2Session(kit, password, text.trim());
  if (notDeployed) {
    s.status('warn', 'Vault not created yet. See below.');
    await finishCreateV2(root, kit, sess.main);
  }
  if (state.chainId !== chainId) throw new Error('Network changed while opening.');
  const st = await readVaultV2(rpcUrl(), kit.vault);
  if (sess.main.hash !== st.mainKeyHash) {
    sess.retired = `This main kit (key ${shortHash(sess.main.hash)}) is not the vault's current main key (${shortHash(st.mainKeyHash)}): it was rotated or replaced by a recovery, or the change that would install it never completed. It can no longer sign. Open the newest main kit.`;
  }
  state.session = sess;
  emit();
  if (sess.retired) s.status('bad', sess.retired);
  else if (st.pending.eta !== 0n) s.status('warn', `V2 vault opened. A recovery proposal by ${sourceLabel(st.pending.source)} is pending: see the banner.`);
  else s.status('ok', 'V2 vault opened.');
}
