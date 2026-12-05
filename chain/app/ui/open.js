// Open vault: paste/upload a QK1 kit + password, validate, derive, compare with the vault on-chain.
import { openKit, KitFormatError, KitPasswordError } from '../lib/kit.js';
import { validateKit, hexToBytes, bytesToHex } from '../lib/signer.js';
import { readVault, hasCode, isKeyUsed } from '../lib/vault.js';
import { state, emit, h, chain, rpcUrl, cs, errText, stepBox, progressBar, deriveInWorker, deployVault, waitClick, STALE_KIT, isStaleKit } from './core.js';

export function renderOpen(root, ctx) {
  const c = chain();
  root.append(h('h2', { text: 'Open a vault' }),
    h('p', { class: 'lead', text: `Load your key kit for ${c.name}. It is decrypted only in this page.` }));
  if (!c.factory) root.append(h('div', { class: 'note warn', text: `Not deployed yet on ${c.name}. Pick another network.` }));

  const s = stepBox('KIT', 'Key kit and password');
  const ta = h('textarea', { placeholder: 'QK1.600000.…', spellcheck: 'false', autocomplete: 'off' });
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
      ctx.go(state.session.retired ? 'open' : 'withdraw');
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
    if (e instanceof KitFormatError) throw new Error('This is not a valid QK1 key kit (truncated or altered?).');
    throw e;
  }
  validateKit(kit, { chainId, version: 1 }); // the stage-1 screen: V2 main and recovery kits are refused here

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
