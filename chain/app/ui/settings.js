// V2 Settings (main kit open): set/replace guardians, replace the recovery key, rotate the main key; and the
// Cancel-recovery screen the banner links to. Every new kit is sealed and saved before anything is sent.
import { freshMainKit, freshRecoveryKit, newSeed } from '../lib/signer.js';
import { keygen, keyHash } from '../lib/mldsa.js';
import { keyId } from '../lib/vault.js';
import { KIND_V2 } from '../lib/abi.js';
import { parseGuardianSet, guardiansEnabled, shortHash, sourceLabel } from '../lib/v2view.js';
import { ROLES_KEPT } from '../lib/roles-view.js';
import { state, emit, h, cs, errText, stepBox, progressBar, deriveInWorker, waitClick } from './core.js';
import { renderRoleSettings } from './roles-settings.js';
import {
  LABEL, ECDSA_NOTE, CLEARS_PENDING, isV2, v2Session, readV2Info, pendingStatus, sealStep, saveMainKit, saveRecoveryKit,
  registerStep, runActionV2,
} from './core-v2.js';

/** Guardian form -> SetGuardians. Resolves with the receipt, or null if cancelled. */
export async function guardiansFlow(parent, ctx) {
  const s = state.session;
  const cur = s.info && s.info.guardians;
  const f = stepBox('GUARDIANS', 'Guardians', 'Three different addresses (any 2 of 3 can propose a new main key), or none.');
  f.body.append(h('div', { class: 'note warn', text: ECDSA_NOTE }));
  if (cur) f.body.append(h('p', { class: 'mono-l', text: guardiansEnabled(cur) ? `Now: ${cur.map(cs).join(', ')}` : 'Now: no guardians' }));
  const ins = [0, 1, 2].map((i) => h('input', { type: 'text', class: 'mono-in', placeholder: `0x… guardian ${i + 1}`, spellcheck: 'false', autocomplete: 'off' }));
  const off = h('input', { type: 'checkbox' });
  const review = h('button', { class: 'pill', type: 'button', text: 'Review' });
  off.addEventListener('change', () => { for (const i of ins) i.disabled = off.checked; });
  f.body.append(...ins.flatMap((i, n) => [h('label', { text: `Guardian ${n + 1}` }), i]),
    h('label', { class: 'radio' }, off, 'No guardians (disable)'), h('div', { class: 'btns' }, review));
  f.box.classList.add('hot');
  parent.append(f.box);
  let g;
  for (;;) {
    await waitClick(review);
    try { g = parseGuardianSet(ins.map((i) => i.value), { disable: off.checked, vault: s.kit.vault }); break; } catch (e) { f.status('bad', errText(e)); }
  }
  for (const el of f.body.querySelectorAll('input,button')) el.disabled = true;
  const on = guardiansEnabled(g);
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.SetGuardians, fields: { guardians: g },
    rows: [['Action', on ? 'Set guardians' : 'Remove all guardians'], ...(on ? g.map((a, i) => [`Guardian ${i + 1}`, a]) : []), ['Also', CLEARS_PENDING]],
  });
  if (receipt) { parent.append(h('div', { class: 'note ok', text: on ? 'Guardians set.' : 'Guardians removed.' })); await ctx.refreshVault(); }
  return receipt;
}

async function replaceRecovery(parent, ctx) {
  const s = state.session;
  const g = stepBox('NEW KEY', 'Generate a new recovery key', 'A fresh random seed; 1024 one-time uses. The current recovery kit stops working once this lands.');
  const gen = h('button', { class: 'pill', type: 'button', text: 'Generate recovery key' });
  const bar = progressBar();
  bar.el.hidden = true;
  g.body.append(bar.el, h('div', { class: 'btns' }, gen));
  parent.append(g.box);
  await waitClick(gen);
  gen.disabled = true;
  bar.el.hidden = false;
  const seed = newSeed();
  const key = await deriveInWorker(seed, bar.set);
  g.box.classList.add('done');
  const kit = freshRecoveryKit(state.chainId, s.kit.vault, seed);
  const sealed = await sealStep(parent, kit, { title: 'Seal the new recovery kit', label: 'Recovery kit password', lead: 'Use a different password from the main kit.' });
  await saveRecoveryKit(parent, kit, sealed.text, key, {
    title: 'Download the NEW recovery kit first',
    lead: 'Nothing is sent until it is saved. Once the change lands, only this recovery kit works; keep it until the vault shows its key.',
  });
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.SetRecovery, fields: { pubSeed: key.pubSeed, root: key.root },
    rows: [['Action', 'Replace the recovery key'], ['New recovery key id', keyId(key.pubSeed, key.root)], ['Then', 'Your old recovery kit stops working'], ['Also', CLEARS_PENDING]],
  });
  if (receipt) { parent.append(h('div', { class: 'note ok', text: 'Recovery key replaced. Destroy old recovery kit copies; keep the new one offline.' })); await ctx.refreshVault(); }
}

async function rotateMain(parent, ctx) {
  const s = state.session;
  const g = stepBox('NEW KEY', 'Generate a new main key', 'A fresh random ML-DSA-65 key. Your current main kit stops working once this lands.');
  const gen = h('button', { class: 'pill', type: 'button', text: 'Generate main key' });
  g.body.append(h('div', { class: 'btns' }, gen));
  parent.append(g.box);
  await waitClick(gen);
  gen.disabled = true;
  const seed = newSeed();
  const kp = keygen(seed);
  const hash = keyHash(kp.pk);
  g.status('ok', `New main key ${shortHash(hash)}.`);
  g.box.classList.add('done');
  const kit = freshMainKit(state.chainId, s.kit.vault, seed);
  const sealed = await sealStep(parent, kit, { title: 'Seal the new main kit', label: 'New main kit password' });
  await saveMainKit(parent, kit, sealed.text, hash, {
    title: 'Download the NEW main kit first', tag: '-new',
    lead: `Nothing is sent until this new kit is saved. After the rotation confirms, only this kit can act as the main key. ${ROLES_KEPT}`,
  });
  await registerStep(parent, kp.pk, hash);
  const receipt = await runActionV2(parent, {
    kind: KIND_V2.RotateMain, fields: { newMainKeyHash: hash },
    rows: [['Action', 'Rotate to a new main key'], ['New main key', hash], ['Then', 'Your current main kit stops working'], ['Also', CLEARS_PENDING],
      ['Roles', 'The daily key, agents, sentinel and freeze stay as they are']],
  });
  if (!receipt) return;
  if (state.session === s) { state.session = v2Session(kit, sealed.password, sealed.text); emit(); }
  parent.append(h('div', { class: 'note ok', text: `Main key rotated. The previous main kit is retired. Keep the new kit. ${ROLES_KEPT}` }));
  await ctx.refreshVault();
}

export function renderSettings(root, ctx) {
  const s = state.session;
  root.append(h('h2', { text: 'Settings' }), h('div', { class: 'note warn', text: `Vex V2 is ${LABEL}.` }),
    h('p', { class: 'lead', text: 'Each change below is one main-key action. New key kits are downloaded before anything is sent.' }));
  if (!isV2(s)) { root.append(h('div', { class: 'note bad', text: 'Open a V2 vault with its main kit first.' })); return; }
  if (s.retired) { root.append(h('div', { class: 'note bad', text: s.retired })); return; }
  if (pendingStatus(s.info).pending) root.append(h('div', { class: 'note warn', text: `A recovery proposal is pending. ${CLEARS_PENDING.replace('This also', 'Each change below also')}` }));
  const flow = h('div');
  const starts = [];
  const section = (no, title, lead, label, fn) => {
    const b = stepBox(no, title, lead);
    const go = h('button', { class: 'pill', type: 'button', text: label });
    b.body.append(h('div', { class: 'btns' }, go));
    root.append(b.box);
    starts.push(go);
    go.addEventListener('click', () => {
      for (const x of starts) x.disabled = true;
      flow.replaceChildren();
      fn(flow, ctx).catch((e) => flow.append(h('div', { class: 'note bad', text: errText(e) })))
        .finally(() => { for (const x of starts) x.disabled = false; });
    });
  };
  section('GUARDIANS', 'Set or replace guardians', `${ECDSA_NOTE} ${CLEARS_PENDING}`, 'Change guardians', guardiansFlow);
  section('RECOVERY', 'Replace the recovery key', `A new recovery kit is made and downloaded first; then the vault switches to it. ${CLEARS_PENDING}`, 'Replace recovery key', replaceRecovery);
  section('MAIN KEY', 'Rotate the main key', `A new main kit is made and downloaded first, the new key is registered (one-time, about 13.9M gas), then the vault switches to it. ${CLEARS_PENDING}`, 'Rotate main key', rotateMain);
  root.append(flow);
  renderRoleSettings(root, ctx);
}

/** Cancel recovery (from the banner): one main-key action, CancelRecovery. */
export function renderCancel(root, ctx) {
  const s = state.session;
  root.append(h('h2', { text: 'Cancel recovery' }),
    h('p', { class: 'lead', text: 'Stop a pending proposal to replace your main key. Do this if you did not start the recovery yourself.' }));
  if (!isV2(s)) { root.append(h('div', { class: 'note bad', text: 'Open a V2 vault with its main kit first.' })); return; }
  if (s.retired) { root.append(h('div', { class: 'note bad', text: s.retired })); return; }
  (async () => {
    s.info = await readV2Info(s.kit.vault);
    emit();
    const st = pendingStatus(s.info);
    if (!st.pending) { root.append(h('div', { class: 'note ok', text: 'No recovery is pending on this vault.' })); return; }
    const p = s.info.pending;
    const receipt = await runActionV2(root, {
      kind: KIND_V2.CancelRecovery, fields: {},
      rows: [['Action', 'Cancel the pending recovery'], ['Proposed new main key', p.newMainKeyHash], ['Proposed by', sourceLabel(p.source)], ['Status', st.text]],
    });
    if (!receipt) return;
    await ctx.refreshVault();
    root.append(h('div', { class: 'note ok', text: 'Recovery cancelled. If you did not start it, replace the recovery key or guardians in Settings: someone has them.' }));
  })().catch((e) => root.append(h('div', { class: 'note bad', text: errText(e) })));
}
