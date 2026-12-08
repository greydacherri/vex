// Recovery: replace a lost main key with the recovery kit, and finalize a pending recovery (anyone, from eta on).
// Order: open recovery kit (role recovery) -> fresh main seed -> seal + download the NEW main kit -> register it if
// needed -> sign the proposal (one recovery leaf) -> seal + download the updated recovery kit -> Send -> eta shown.
import { openKit, sealKit, KitFormatError, KitPasswordError, OLD_KIT_MESSAGE } from '../lib/kit.js';
import { validateKit, kitRole, freshMainKit, newSeed, hexToBytes, bytesToHex } from '../lib/signer.js';
import { keygen, keyHash } from '../lib/mldsa.js';
import { encodeFinalizeRecovery } from '../lib/abi.js';
import { simulate } from '../lib/vault.js';
import { readVaultV2, prepareRecovery, recoveryRejection } from '../lib/vault-v2.js';
import { shortHash, sourceLabel, isOlderRecoveryCopy, guardiansEnabled } from '../lib/v2view.js';
import { parseAddress } from '../lib/units.js';
import { ROLES_KEPT } from '../lib/roles-view.js';
import {
  state, h, chain, rpcUrl, cs, errText, stepBox, progressBar, deriveInWorker, waitClick, saveKitStep, ensureAccount,
  sendAndWait, signingLock, explorerLink, simulateSigned,
} from './core.js';
import {
  RECOVERY_SAVE_WARNING, v2Ready, vaultVersion, readV2Info, pendingStatus, sealStep, saveMainKit, registerStep,
  recKitName,
} from './core-v2.js';

/** Revealed recovery leaves seen in this page, per vault and recovery key: an older kit copy is refused. */
const seen = new Map();
const seenKey = (kit, key) => `${kit.chainId}:${kit.vault.toLowerCase()}:${bytesToHex(key.root)}`;

/**
 * Pending-recovery status of `vault` with a Finalize button (enabled from eta on; anyone may press it).
 * finalizeRecovery does not move the vault nonce: if a vault ever returned to an older main key, that key's unsent
 * signed actions at the current nonce would become valid again. Never re-install an old main key (README).
 */
export function finalizeBox(parent, vault) {
  const s = stepBox('STATUS', 'Recovery status', `Vault ${cs(vault)}`);
  const info = h('div');
  const fin = h('button', { class: 'pill', type: 'button', text: 'Finalize recovery', disabled: true });
  const again = h('button', { class: 'pill ghost sm', type: 'button', text: 'Refresh' });
  s.body.append(info, h('div', { class: 'btns' }, fin, again));
  parent.append(s.box);
  let st = null;
  const show = async () => {
    st = await readV2Info(vault);
    const ps = pendingStatus(st);
    if (!ps.pending) {
      info.replaceChildren(h('p', { text: 'No recovery is pending. Main key: ' }, h('code', { text: st.mainKeyHash })));
      fin.disabled = true;
      return;
    }
    info.replaceChildren(h('dl', {},
      h('dt', { text: 'Proposed main key' }), h('dd', { class: 'mono', text: st.pending.newMainKeyHash }),
      h('dt', { text: 'Proposed by' }), h('dd', { text: sourceLabel(st.pending.source) }),
      h('dt', { text: 'Earliest finalize' }), h('dd', { text: `${new Date(Number(st.pending.eta) * 1000).toUTCString()} (chain time)` }),
      h('dt', { text: 'Status' }), h('dd', { text: ps.text })));
    fin.disabled = !ps.ready;
  };
  const refresh = () => show().catch((e) => s.status('bad', errText(e)));
  again.addEventListener('click', refresh);
  const timer = setInterval(() => { if (!s.box.isConnected) clearInterval(timer); else if (st && pendingStatus(st).pending) refresh(); }, 30000);
  fin.addEventListener('click', async () => {
    fin.disabled = true;
    try {
      const tx = { to: vault, data: encodeFinalizeRecovery() };
      s.status('info', 'Simulating…');
      await simulate(rpcUrl(), { from: await ensureAccount(), ...tx });
      const { hash } = await sendAndWait(tx, s);
      s.status('ok', `Recovery finalized: the proposed key is now the main key. Open the vault with the new main kit. ${ROLES_KEPT}`);
      s.body.append(h('p', {}, 'Transaction: ', explorerLink('tx', hash)));
    } catch (e) { s.status('bad', errText(e)); }
    await refresh();
  });
  refresh();
  return s;
}

function kitInput(s, label) {
  const ta = h('textarea', { placeholder: 'VX1.600000.…', spellcheck: 'false', autocomplete: 'off' });
  const file = h('input', { type: 'file', accept: '.txt,text/plain' });
  const pw = h('input', { type: 'password', autocomplete: 'current-password' });
  file.addEventListener('change', async () => { if (file.files[0]) ta.value = (await file.files[0].text()).trim(); });
  s.body.append(h('label', { text: `${label} file` }), file, h('label', { text: 'or paste it' }), ta, h('label', { text: 'Password' }), pw);
  return { ta, pw };
}

async function openRecoveryKit(text, password) {
  let kit;
  try { kit = await openKit(text, password); } catch (e) {
    if (e instanceof KitPasswordError) throw new Error('Wrong password, or the kit was altered.');
    if (e instanceof KitFormatError) throw new Error(e.message === OLD_KIT_MESSAGE ? e.message : 'This is not a valid VX1 key kit (truncated or altered?).');
    throw e;
  }
  const role = kitRole(kit);
  if (role === 'main') throw new Error('This is a main-key kit. Recovery needs the RECOVERY kit; open a main kit on the Open tab.');
  if (role === 'v1') throw new Error('This is a stage-1 key kit. Stage-1 vaults have no recovery key; open it on the Open tab.');
  return validateKit(kit, { chainId: state.chainId, version: 2, role: 'recovery' });
}

async function recoverFlow(root, kitBox, ui, bar) {
  const chainId = state.chainId;
  const url = rpcUrl();
  const password = ui.pw.value;
  let kit = await openRecoveryKit(ui.ta.value, password);
  if ((await vaultVersion(kit.vault)) !== 2) throw new Error(`No V2 vault at ${cs(kit.vault)} on ${chain().name}.`);
  bar.el.hidden = false;
  const key = await deriveInWorker(hexToBytes(kit.seed, 32), bar.set);
  const st = await readVaultV2(url, kit.vault);
  if (bytesToHex(st.recPubSeed) !== bytesToHex(key.pubSeed) || bytesToHex(st.recRoot) !== bytesToHex(key.root)) {
    throw new Error('This recovery kit is not the vault\'s current recovery key (it was replaced). Use the newest recovery kit.');
  }
  if (isOlderRecoveryCopy(kit, seen.get(seenKey(kit, key)))) {
    throw new Error('This is an older copy of the recovery kit: this page already saved a newer one with more used leaves. Open the newest file.');
  }
  ui.pw.value = '';
  kitBox.status('ok', `Recovery kit opened for ${cs(kit.vault)}. Used recovery leaves on-chain: ${st.recHighestUsed + 1} of 1024.`);
  kitBox.box.classList.add('done');
  if (st.pending.eta !== 0n) {
    root.append(h('div', { class: 'note warn', text: `A recovery proposal (${sourceLabel(st.pending.source)}, key ${shortHash(st.pending.newMainKeyHash)}) is already pending. No new proposal can be made until it is finalized or cancelled.` }));
    finalizeBox(root, cs(kit.vault));
    return;
  }

  // New main key: saved before anything is sent.
  const g = stepBox('NEW MAIN KEY', 'Generate a new main key', 'A fresh random ML-DSA-65 key that will replace the lost one.');
  const gen = h('button', { class: 'pill', type: 'button', text: 'Generate main key' });
  g.body.append(h('div', { class: 'btns' }, gen));
  root.append(g.box);
  await waitClick(gen);
  gen.disabled = true;
  const seed = newSeed();
  const kp = keygen(seed);
  const hash = keyHash(kp.pk);
  g.status('ok', `New main key ${shortHash(hash)}.`);
  g.box.classList.add('done');
  const mainKit = freshMainKit(chainId, kit.vault, seed);
  const sealed = await sealStep(root, mainKit, { title: 'Seal the new main kit', label: 'New main kit password' });
  await saveMainKit(root, mainKit, sealed.text, hash, {
    title: 'Download the NEW main kit first', tag: '-new',
    lead: `Nothing is sent until it is saved. Once the recovery finalizes (48 hours after the proposal), only this kit can act as the main key. ${ROLES_KEPT}`,
  });
  await registerStep(root, kp.pk, hash);

  // Propose: one recovery leaf is burned as soon as the signature exists.
  const c = stepBox('CONFIRM', 'Propose the new main key',
    'Signing uses one one-time leaf of your recovery key. After 48 hours anyone can finalize; until then the current main key can cancel.');
  c.box.classList.add('confirm', 'hot');
  c.body.append(h('dl', {}, h('dt', { text: 'Vault' }), h('dd', { class: 'mono', text: cs(kit.vault) }),
    h('dt', { text: 'New main key' }), h('dd', { class: 'mono', text: hash }),
    h('dt', { text: 'Network' }), h('dd', { text: `${chain().name} (chain ${chainId})` })));
  const sign = h('button', { class: 'pill', type: 'button', text: 'Sign proposal' });
  c.body.append(h('div', { class: 'btns' }, sign));
  root.append(c.box);
  let p;
  for (;;) {
    await waitClick(sign);
    sign.disabled = true;
    const owner = {};
    let token;
    try {
      token = signingLock.acquire(owner);
      if (state.chainId !== chainId) throw new Error('Network changed. Start again.');
      p = await prepareRecovery({ url, chainId, kit, key, newMainKeyHash: hash });
      signingLock.check(token, owner);
      seen.set(seenKey(kit, key), [...p.kitAfter.revealed]);
      break;
    } catch (e) { c.status('bad', errText(e)); sign.disabled = false; } finally { if (token) signingLock.release(token); }
  }
  kit = p.kitAfter;
  const recText = await sealKit(kit, password);
  if (JSON.stringify(await openKit(recText, password)) !== JSON.stringify(kit)) {
    throw new Error('The re-sealed recovery kit did not open to the same content. Nothing was sent; start again with the same kit file.');
  }
  c.status('ok', `Signed with recovery leaf ${p.leaf}${p.retry ? ' (re-send of the same proposal)' : ''}; signature verified locally.`);
  root.append(h('div', { class: 'note bad', text: RECOVERY_SAVE_WARNING }));
  await saveKitStep(root, {
    text: recText, filename: recKitName(kit, key), title: 'Save the updated recovery kit before sending',
    lead: `Recovery leaf ${p.leaf} is now spent. ${RECOVERY_SAVE_WARNING} Store it offline, separately from the main kit.`,
  });

  const b = stepBox('SEND', 'Broadcast the proposal');
  const send = h('button', { class: 'pill', type: 'button', text: 'Send transaction' });
  b.body.append(h('div', { class: 'btns' }, send));
  b.box.classList.add('hot');
  root.append(b.box);
  for (;;) {
    await waitClick(send);
    send.disabled = true;
    try {
      if (!root.isConnected || state.chainId !== chainId) throw new Error('This screen is no longer active. Not sending.');
      const tx = { to: kit.vault, data: p.calldata };
      b.status('info', 'Simulating through your wallet…');
      await simulateSigned({ from: await ensureAccount(), ...tx });
      const { hash: txh, receipt } = await sendAndWait(tx, b);
      b.body.append(h('p', {}, 'Transaction: ', explorerLink('tx', txh)));
      b.box.classList.remove('hot');
      const rejected = recoveryRejection(receipt, kit.vault);
      if (rejected) {
        // Mined, the leaf is burned, but no proposal was made (for example a guardian proposal landed first).
        b.status('bad', `Mined, but the vault made no proposal: ${rejected.reason}. Recovery leaf ${rejected.leaf} is spent. Check the vault, then start again with the updated recovery kit.`);
        return;
      }
      b.status('ok', 'Proposal confirmed. The 48-hour delay has started.');
      break;
    } catch (e) {
      b.status('bad', `${errText(e)} The leaf stays spent; re-sending is only possible for this exact proposal.`);
      send.disabled = false;
      send.textContent = 'Try sending again';
    }
  }
  finalizeBox(root, cs(kit.vault));
}

/**
 * Lost both the main kit and the recovery kit: make a new main key for guardian recovery. Order: vault check ->
 * fresh main seed -> seal + download the NEW main kit -> register (skipped if registered) -> show the hash to hand
 * to two guardians. Nothing is proposed from here: guardians approve on the Guardian tab.
 */
async function guardianKeyFlow(root, vaultIn, box) {
  const vault = parseAddress(vaultIn.value, 'Vault address');
  if ((await vaultVersion(vault)) !== 2) throw new Error(`No V2 vault at ${vault} on ${chain().name}.`);
  const st = await readVaultV2(rpcUrl(), vault);
  if (!guardiansEnabled(st.guardians)) throw new Error('This vault has no guardians. Only the recovery kit can recover it.');
  vaultIn.disabled = true;
  box.status('ok', `V2 vault with guardians: ${st.guardians.map(cs).join(', ')}.`);
  if (st.pending.eta !== 0n) {
    root.append(h('div', { class: 'note warn', text: `A recovery proposal (${sourceLabel(st.pending.source)}, key ${shortHash(st.pending.newMainKeyHash)}) is already pending.` }));
    finalizeBox(root, vault);
    return;
  }
  const g = stepBox('NEW MAIN KEY', 'Generate a new main key', 'A fresh random ML-DSA-65 key for this vault. Your guardians will approve exactly this key.');
  const gen = h('button', { class: 'pill', type: 'button', text: 'Generate main key' });
  g.body.append(h('div', { class: 'btns' }, gen));
  root.append(g.box);
  await waitClick(gen);
  gen.disabled = true;
  const seed = newSeed();
  const kp = keygen(seed);
  const hash = keyHash(kp.pk);
  g.status('ok', `New main key ${shortHash(hash)}.`);
  g.box.classList.add('done');
  const mainKit = freshMainKit(state.chainId, vault, seed);
  const sealed = await sealStep(root, mainKit, { title: 'Seal the new main kit', label: 'New main kit password' });
  await saveMainKit(root, mainKit, sealed.text, hash, {
    title: 'Download the NEW main kit first', tag: '-new',
    lead: `Nothing is sent until it is saved. Once the guardian recovery finalizes, only this kit can act as the main key. ${ROLES_KEPT}`,
  });
  await registerStep(root, kp.pk, hash);

  const out = stepBox('HAND OVER', 'Send this key hash to two of your guardians');
  const copy = h('button', { class: 'pill ghost sm', type: 'button', text: 'Copy key hash' });
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(hash); out.status('ok', 'Copied. Check the first and last characters after pasting.'); } catch (e) { out.status('bad', errText(e)); }
  });
  out.body.append(h('p', { class: 'mono', text: hash }), h('div', { class: 'btns' }, copy),
    h('ol', {},
      h('li', { text: `Send this hash and the vault address (${vault}) to two of your guardians, through a channel they can trust is you.` }),
      h('li', { text: 'Each of them opens the Guardian tab, connects their guardian wallet and approves this hash.' }),
      h('li', { text: 'The second approval starts a 48-hour delay. Your old main key can still cancel during that time.' }),
      h('li', { text: 'After 48 hours anyone can press Finalize below (or under "Check or finalize" above). Then open the vault with the new main kit.' })));
  out.box.classList.add('hot');
  root.append(out.box);
  finalizeBox(root, vault);
}

export function renderRecovery(root) {
  root.append(h('h2', { text: 'Recovery' }), h('p', { class: 'lead', text: 'Lost your main key? Your recovery kit can propose a new main key. It takes effect 48 hours after the proposal; the current main key can cancel it during that time. After 48 hours anyone can finalize it.' }));
  if (!v2Ready()) { root.append(h('div', { class: 'note warn', text: `V2 vaults are not deployed yet on ${chain().name}.` })); return; }

  const f = stepBox('FINALIZE', 'Check or finalize a pending recovery', 'Anyone may finalize once the 48 hours have passed.');
  const addr = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… vault address', spellcheck: 'false', autocomplete: 'off' });
  if (state.session) addr.value = cs(state.session.kit.vault);
  const check = h('button', { class: 'pill ghost', type: 'button', text: 'Check vault' });
  const out = h('div');
  f.body.append(h('label', { text: 'Vault address' }), addr, h('div', { class: 'btns' }, check), out);
  root.append(f.box);
  check.addEventListener('click', async () => {
    out.replaceChildren();
    try {
      const v = parseAddress(addr.value, 'Vault address');
      if ((await vaultVersion(v)) !== 2) throw new Error(`No V2 vault at ${v} on ${chain().name}.`);
      finalizeBox(out, v);
    } catch (e) { f.status('bad', errText(e)); }
  });

  const gd = stepBox('GUARDIANS', 'Lost your keys? Recover with guardians',
    'No recovery kit? If the vault has guardians, make a new main key here and ask two guardians to approve it. Guardians are ordinary wallets (not post-quantum).');
  const gVault = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… vault address', spellcheck: 'false', autocomplete: 'off' });
  if (state.session) gVault.value = cs(state.session.kit.vault);
  const gGo = h('button', { class: 'pill ghost', type: 'button', text: 'Start guardian recovery' });
  gd.body.append(h('label', { text: 'Vault address' }), gVault, h('div', { class: 'btns' }, gGo));
  const gFlow = h('div');
  gGo.addEventListener('click', async () => {
    gGo.disabled = true;
    gFlow.replaceChildren();
    try { await guardianKeyFlow(gFlow, gVault, gd); } catch (e) { gd.status('bad', errText(e)); gGo.disabled = false; gVault.disabled = false; }
  });

  const k = stepBox('RECOVER', 'Recover with the recovery kit', 'The kit is decrypted only in this page.');
  const ui = kitInput(k, 'Recovery kit');
  const bar = progressBar();
  bar.el.hidden = true;
  const go = h('button', { class: 'pill', type: 'button', text: 'Open recovery kit' });
  k.body.append(bar.el, h('div', { class: 'btns' }, go));
  root.append(k.box);
  const flow = h('div');
  root.append(flow, gd.box, gFlow);
  go.addEventListener('click', async () => {
    go.disabled = true;
    flow.replaceChildren();
    try { await recoverFlow(flow, k, ui, bar); } catch (e) { k.status('bad', errText(e)); go.disabled = false; } finally { bar.el.hidden = true; }
  });
}
