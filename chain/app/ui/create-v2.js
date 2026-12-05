// Create a V2 vault. Order (nothing is sent before both kits are saved):
//   fresh main seed + fresh recovery seed (crypto.getRandomValues) -> derive keys -> locally verified CREATE2 address
//   -> seal main kit, seal recovery kit (each opened again) -> download MAIN kit -> download RECOVERY kit
//   -> register the main key (skipped if already registered) -> factoryV2.create at the verified address
//   -> optional: set guardians (a main-key action).
// newV2Vault/deployV2 are shared with Migrate (V2 and stage-1 -> V2) and with Open (finish an interrupted create).
import { openKit, KitFormatError, KitPasswordError, OLD_KIT_MESSAGE } from '../lib/kit.js';
import { freshMainKit, freshRecoveryKit, newSeed, validateKit, hexToBytes, bytesToHex } from '../lib/signer.js';
import { keygen, keyHash } from '../lib/mldsa.js';
import { encodeCreateV2 } from '../lib/abi.js';
import { simulate, hasCode } from '../lib/vault.js';
import { predictVaultV2, readVaultV2 } from '../lib/vault-v2.js';
import { NO_GUARDIANS, shortHash } from '../lib/v2view.js';
import { sameAddress } from '../lib/units.js';
import {
  state, emit, h, chain, rpcUrl, cs, errText, stepBox, progressBar, deriveInWorker, waitClick, ensureAccount, sendAndWait,
} from './core.js';
import {
  netV2, v2Ready, v2Session, sealStep, saveMainKit, saveRecoveryKit, registerStep,
} from './core-v2.js';
import { guardiansFlow } from './settings.js';

const args = (main, recKey) => ({ mainKeyHash: main.hash, recPubSeed: recKey.pubSeed, recRoot: recKey.root, guardians: [...NO_GUARDIANS] });

/**
 * Keys and kits for a new V2 vault; both kits are sealed and saved (main first, then recovery) before returning.
 * Sends nothing. Resolves with { vault, mainKit, main, mainPassword, mainText, recKit, recKey }.
 */
export async function newV2Vault(parent, { what = 'vault' } = {}) {
  const s1 = stepBox('KEYS', `Generate the ${what} keys`,
    'Two fresh random keys are made in this browser: a main key (ML-DSA-65, post-quantum) for daily use, and a recovery key (hash-based one-time signatures, 1024 uses) for replacing a lost main key.');
  const gen = h('button', { class: 'pill', type: 'button', text: 'Generate keys' });
  const bar = progressBar();
  bar.el.hidden = true;
  s1.body.append(bar.el, h('div', { class: 'btns' }, gen));
  parent.append(s1.box);
  let vault; let mainSeed; let main; let recSeed; let recKey;
  for (;;) {
    await waitClick(gen);
    gen.disabled = true;
    try {
      mainSeed = newSeed();
      recSeed = newSeed();
      const kp = keygen(mainSeed);
      main = { ...kp, hash: keyHash(kp.pk) };
      bar.el.hidden = false;
      recKey = await deriveInWorker(recSeed, bar.set);
      vault = cs(await predictVaultV2(rpcUrl(), netV2(), args(main, recKey))); // local CREATE2, cross-checked with the factory
      if (await hasCode(rpcUrl(), vault)) throw new Error('A vault already exists for these keys. This should never happen; reload and try again.');
      break;
    } catch (e) { s1.status('bad', errText(e)); gen.disabled = false; }
  }
  s1.status('ok', `Keys ready. Main key ${shortHash(main.hash)}. Vault address (not deployed yet): ${vault} (computed locally and confirmed by the factory). Do not deposit until the vault is created.`);
  s1.box.classList.add('done');

  const mainKit = freshMainKit(state.chainId, vault, mainSeed);
  const recKit = freshRecoveryKit(state.chainId, vault, recSeed);
  const m = await sealStep(parent, mainKit, {
    title: 'Seal the main kit', label: 'Main kit password',
    lead: 'Encrypted with this password (PBKDF2, 600k rounds, AES-256-GCM). There is no password reset.',
  });
  const r = await sealStep(parent, recKit, {
    title: 'Seal the recovery kit', label: 'Recovery kit password',
    lead: 'Use a different password from the main kit. It replaces a lost main key; anyone with this kit and its password can take over the vault 48 hours after proposing unless the main key cancels, so guard it as carefully as the main kit.',
  });
  await saveMainKit(parent, mainKit, m.text, main.hash, { title: 'Download the MAIN kit (1 of 2)' });
  await saveRecoveryKit(parent, recKit, r.text, recKey, {
    title: 'Download the RECOVERY kit (2 of 2)',
    lead: `Store it offline, separately from the main kit. With it you can replace a lost main key (48-hour delay, cancellable by the main key). Valid only on ${chain().name}. The vault is not created yet: do not deposit until it is.`,
  });
  return { vault, mainKit, main, mainPassword: m.password, mainText: m.text, recKit, recKey };
}

/** Register the main key if needed, then create the vault at `vault` (locally verified) and check what it holds. */
export async function deployV2(parent, { vault, main, recKey }) {
  await registerStep(parent, main.pk, main.hash);
  const url = rpcUrl();
  const s = stepBox('CREATE', 'Create the vault', `One transaction from your wallet to the Keycove V2 factory on ${chain().name}. Address ${vault}.`);
  const go = h('button', { class: 'pill', type: 'button', text: 'Create vault' });
  s.body.append(h('div', { class: 'btns' }, go));
  s.box.classList.add('hot');
  parent.append(s.box);
  for (;;) {
    await waitClick(go);
    go.disabled = true;
    try {
      const a = args(main, recKey);
      const predicted = await predictVaultV2(url, netV2(), a);
      if (!sameAddress(predicted, vault)) throw new Error(`The address is now ${predicted}, not ${vault}. Refusing to create.`);
      if (!(await hasCode(url, vault))) {
        const tx = { to: chain().factoryV2, data: encodeCreateV2(a) };
        s.status('info', 'Simulating…');
        await simulate(url, { from: await ensureAccount(), ...tx });
        await sendAndWait(tx, s);
      }
      const st = await readVaultV2(url, vault);
      if (st.mainKeyHash !== main.hash.toLowerCase() || bytesToHex(st.recRoot) !== bytesToHex(recKey.root)
        || bytesToHex(st.recPubSeed) !== bytesToHex(recKey.pubSeed)) throw new Error('The vault at that address does not hold these keys.');
      s.status('ok', 'Vault created and holds your keys.');
      s.box.classList.replace('hot', 'done');
      return st;
    } catch (e) { s.status('bad', errText(e)); go.disabled = false; }
  }
}

export function renderCreateV2(root, ctx) {
  root.append(h('p', { class: 'lead', text: 'Two key kit files are made in this browser: a main kit for daily use and a recovery kit to keep offline. Both are downloaded before any transaction is sent. Lose both (or their passwords) and the funds are gone.' }));
  if (!v2Ready()) { root.append(h('div', { class: 'note warn', text: `V2 vaults are not deployed yet on ${chain().name}. Pick another network.` })); return; }
  (async () => {
    const chainId = state.chainId;
    const v = await newV2Vault(root);
    await deployV2(root, v);
    if (state.chainId !== chainId) return;
    state.session = v2Session(v.mainKit, v.mainPassword, v.mainText);
    emit();
    await ctx.refreshVault();
    await optionalGuardians(root, ctx);
    ctx.go('deposit');
  })().catch((e) => root.append(h('div', { class: 'note bad', text: errText(e) })));
}

async function optionalGuardians(root, ctx) {
  const s = stepBox('OPTIONAL', 'Add guardians?', 'Three addresses, any two of which can propose a new main key if you lose yours. You can do this later in Settings.');
  s.body.append(h('div', { class: 'note warn', text: 'Guardians are ordinary wallets (not post-quantum). A guardian proposal only takes effect 48 hours later, and your main key can cancel it.' }));
  const yes = h('button', { class: 'pill', type: 'button', text: 'Set guardians now' });
  const no = h('button', { class: 'pill ghost', type: 'button', text: 'Skip' });
  s.body.append(h('div', { class: 'btns' }, yes, no));
  root.append(s.box);
  const want = await Promise.race([waitClick(yes).then(() => true), waitClick(no).then(() => false)]);
  yes.disabled = true; no.disabled = true;
  s.box.classList.add('done');
  if (want) await guardiansFlow(root, ctx);
}

/**
 * Open found no contract at a V2 main kit's address: the create was interrupted after the kits were saved.
 * Ask for the recovery kit, check that both kits give exactly this address, then register + create.
 */
export async function finishCreateV2(root, mainKit, main) {
  const s = stepBox('FINISH', 'This V2 vault was never created',
    `No contract at ${cs(mainKit.vault)} on ${chain().name}. To create it, load the recovery kit saved with this main kit.`);
  const ta = h('textarea', { placeholder: 'KC1.600000.…', spellcheck: 'false', autocomplete: 'off' });
  const file = h('input', { type: 'file', accept: '.txt,text/plain' });
  const pw = h('input', { type: 'password', autocomplete: 'current-password' });
  const go = h('button', { class: 'pill', type: 'button', text: 'Check recovery kit' });
  const bar = progressBar();
  bar.el.hidden = true;
  file.addEventListener('change', async () => { if (file.files[0]) ta.value = (await file.files[0].text()).trim(); });
  s.body.append(h('label', { text: 'Recovery kit file' }), file, h('label', { text: 'or paste it' }), ta,
    h('label', { text: 'Recovery kit password' }), pw, bar.el, h('div', { class: 'btns' }, go));
  s.box.classList.add('hot');
  root.append(s.box);
  let recKey;
  for (;;) {
    await waitClick(go);
    go.disabled = true;
    try {
      let rk;
      try { rk = await openKit(ta.value, pw.value); } catch (e) {
        if (e instanceof KitPasswordError) throw new Error('Wrong password, or the kit was altered.');
        if (e instanceof KitFormatError) throw new Error(e.message === OLD_KIT_MESSAGE ? e.message : 'This is not a valid KC1 key kit.');
        throw e;
      }
      validateKit(rk, { chainId: state.chainId, version: 2, role: 'recovery' });
      if (!sameAddress(rk.vault, mainKit.vault)) throw new Error('This recovery kit belongs to another vault.');
      bar.el.hidden = false;
      recKey = await deriveInWorker(hexToBytes(rk.seed, 32), bar.set);
      const predicted = await predictVaultV2(rpcUrl(), netV2(), args(main, recKey));
      if (!sameAddress(predicted, mainKit.vault)) throw new Error('These two kits do not give this vault address. Refusing.');
      break;
    } catch (e) { s.status('bad', errText(e)); go.disabled = false; }
  }
  pw.value = '';
  s.status('ok', 'The two kits match this address.');
  s.box.classList.replace('hot', 'done');
  await deployV2(root, { vault: cs(mainKit.vault), main, recKey });
}

