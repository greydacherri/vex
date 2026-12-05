// Create vault: fresh seed -> derive key (worker) -> predict address -> seal + save kit -> deploy.
import { sealKit, openKit } from '../lib/kit.js';
import { freshKit, newSeed } from '../lib/signer.js';
import { predictVault, hasCode } from '../lib/vault.js';
import {
  state, emit, h, chain, net, rpcUrl, cs, errText, stepBox, progressBar, deriveInWorker,
  saveKitStep, kitFilename, passwordPair, deployVault, waitClick,
} from './core.js';
import { LABEL, v2Ready } from './core-v2.js';
import { renderCreateV2 } from './create-v2.js';

/** Create: a V2 vault by default (where deployed); the stage-1 vault stays available. */
export function renderCreate(root, ctx) {
  root.append(h('h2', { text: 'Create a vault' }));
  const v2 = h('button', { class: 'pill sm', type: 'button', text: 'V2 vault (recommended)' });
  const v1 = h('button', { class: 'pill ghost sm', type: 'button', text: 'Stage-1 vault' });
  const body = h('div');
  root.append(h('div', { class: 'btns' }, v2, v1),
    h('p', { class: 'mono-l', text: `V2: post-quantum main key (ML-DSA-65) + offline recovery key + optional guardians. ${LABEL}. Stage-1: one hash-based key with 1024 one-time uses, no recovery.` }), body);
  const pick = (isV2) => {
    v2.className = `pill sm${isV2 ? '' : ' ghost'}`;
    v1.className = `pill sm${isV2 ? ' ghost' : ''}`;
    body.replaceChildren();
    if (isV2) renderCreateV2(body, ctx); else renderCreateV1(body, ctx);
  };
  v2.addEventListener('click', () => pick(true));
  v1.addEventListener('click', () => pick(false));
  pick(v2Ready());
}

function renderCreateV1(root, ctx) {
  const c = chain();
  root.append(h('p', { class: 'lead', text: 'A new random key is made in this browser. You get an encrypted key kit file: it is the only way to spend from the vault. Lose it or its password and the funds are gone.' }));
  if (!c.factory) { root.append(h('div', { class: 'note warn', text: `Not deployed yet on ${c.name}. Pick another network to create a vault.` })); return; }
  flow(root, ctx).catch((e) => root.append(h('div', { class: 'note bad', text: errText(e) })));
}

async function flow(root, ctx) {
  const chainId = state.chainId;
  // 1. key
  const s1 = stepBox('STEP 1', 'Generate a fresh key', 'About 1024 one-time keys are derived from 32 random bytes. This takes a few seconds.');
  const gen = h('button', { class: 'pill', type: 'button', text: 'Generate key' });
  const bar = progressBar();
  bar.el.hidden = true;
  s1.body.append(bar.el, h('div', { class: 'btns' }, gen));
  root.append(s1.box);
  await waitClick(gen);
  gen.disabled = true;
  bar.el.hidden = false;
  const seed = newSeed();
  const key = await deriveInWorker(seed, bar.set);
  const vault = cs(await predictVault(rpcUrl(), net(), key.pubSeed, key.root));
  if (await hasCode(rpcUrl(), vault)) throw new Error('A vault already exists for this key. This should never happen; reload and try again.');
  s1.status('ok', `Key ready. Your vault address will be ${vault}`);
  s1.box.classList.add('done');

  // 2. password + save
  const s2 = stepBox('STEP 2', 'Seal the key kit', 'The kit is encrypted with this password (PBKDF2, 600k rounds, AES-256-GCM). There is no recovery.');
  const pw = passwordPair();
  const seal = h('button', { class: 'pill', type: 'button', text: 'Seal kit' });
  s2.body.append(pw.el, h('div', { class: 'btns' }, seal));
  root.append(s2.box);
  let password; let text;
  const kit = freshKit(chainId, vault, seed);
  for (;;) {
    await waitClick(seal);
    try {
      password = pw.get();
      seal.disabled = true;
      s2.status('info', 'Sealing…');
      text = await sealKit(kit, password);
      await openKit(text, password); // round-trip before anything depends on it
      break;
    } catch (e) {
      s2.status('bad', errText(e));
      seal.disabled = false;
    }
  }
  s2.status('ok', 'Sealed.');
  s2.box.classList.add('done');
  await saveKitStep(root, {
    text, filename: kitFilename(kit, key),
    title: 'Download the key kit',
    lead: `Store copies offline. Anyone with the file and the password can spend; without both, nobody can. Each signature saves a newer kit file: always open the one with the highest leaf number; keep older ones only as backups. This vault address is valid only on ${chain().name}. Never use this kit on another network.`,
  });

  // 3. deploy
  const s3 = stepBox('STEP 3', 'Deploy the vault', `One transaction from your wallet to the Keycove factory on ${chain().name}.`);
  const dep = h('button', { class: 'pill', type: 'button', text: 'Deploy vault' });
  s3.body.append(h('div', { class: 'btns' }, dep));
  root.append(s3.box);
  for (;;) {
    await waitClick(dep);
    dep.disabled = true;
    try {
      await deployVault(vault, key, s3);
      break;
    } catch (e) {
      s3.status('bad', errText(e));
      dep.disabled = false;
    }
  }
  if (state.chainId !== chainId) return;
  state.session = { kit, key, password, sealed: text, retired: null, info: null };
  emit();
  s3.status('ok', 'Vault deployed. Next: deposit.');
  await ctx.refreshVault();
  ctx.go('deposit');
}
