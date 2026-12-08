// Rotate key (same vault, fresh key) and Migrate (fresh vault, move everything).
// Both always use a NEW random seed and make the user save the NEW kit before anything is sent.
import { sealKit, openKit } from '../lib/kit.js';
import { freshKit, newSeed, bytesToHex } from '../lib/signer.js';
import { isKeyUsed, predictVault, hasCode, getBalance, tokenInfo } from '../lib/vault.js';
import { parseAddress, isZeroAddress, sameAddress, formatUnits, formatTokenAmount } from '../lib/units.js';
import {
  state, emit, h, chain, net, rpcUrl, cs, errText, stepBox, progressBar, deriveInWorker,
  saveKitStep, kitFilename, passwordPair, deployVault, runAction, waitClick,
} from './core.js';
import { readVaultV2 } from '../lib/vault-v2.js';
import { v2Ready, v2Session } from './core-v2.js';
import { newV2Vault, deployV2 } from './create-v2.js';

/** Steps shared by both: generate + derive a fresh key, then seal and save its kit. */
async function newKeyAndKit(root, { vaultFor, title }) {
  const s1 = stepBox('NEW KEY', title, 'A fresh random seed is generated. It is never the same as any earlier key.');
  const gen = h('button', { class: 'pill', type: 'button', text: 'Generate new key' });
  const bar = progressBar();
  bar.el.hidden = true;
  s1.body.append(bar.el, h('div', { class: 'btns' }, gen));
  root.append(s1.box);
  await waitClick(gen);
  gen.disabled = true;
  bar.el.hidden = false;
  const seed = newSeed();
  const key = await deriveInWorker(seed, bar.set);
  const vault = cs(await vaultFor(key));
  s1.status('ok', 'New key ready.');
  s1.box.classList.add('done');

  const s2 = stepBox('NEW KIT', 'Seal the new kit', 'A password for the new kit (it may equal the old one).');
  const pw = passwordPair('New kit password');
  const seal = h('button', { class: 'pill', type: 'button', text: 'Seal new kit' });
  s2.body.append(pw.el, h('div', { class: 'btns' }, seal));
  root.append(s2.box);
  const kit = freshKit(state.chainId, vault, seed);
  let password; let text;
  for (;;) {
    await waitClick(seal);
    try {
      password = pw.get();
      seal.disabled = true;
      text = await sealKit(kit, password);
      await openKit(text, password);
      break;
    } catch (e) { s2.status('bad', errText(e)); seal.disabled = false; }
  }
  s2.box.classList.add('done');
  await saveKitStep(root, {
    text, filename: kitFilename(kit, key, '-new'),
    title: 'Download the NEW kit first',
    lead: 'Nothing is sent until this new kit is saved. After the transaction confirms, only this kit can spend. Keep every new kit until the vault shows its key.',
  });
  return { kit, key, password, sealed: text, retired: null, info: null };
}

function refuseIfRetired(root) {
  const s = state.session;
  if (!s.retired) return false;
  root.append(h('div', { class: 'note bad', text: s.retired }));
  return true;
}

export function renderRotate(root, ctx) {
  root.append(h('h2', { text: 'Rotate key' }),
    h('p', { class: 'lead', text: 'Replace this vault\'s key with a fresh one: 1024 new leaves, same address, funds stay put. Uses one leaf of the current key (leaf 1023 is kept for this).' }));
  if (refuseIfRetired(root)) return;
  const vault = state.session.kit.vault;
  (async () => {
    const fresh = await newKeyAndKit(root, {
      title: 'Generate the new key',
      vaultFor: async (key) => {
        if (await isKeyUsed(rpcUrl(), vault, key.pubSeed, key.root)) throw new Error('This key was used before. Reload and retry.');
        return vault;
      },
    });
    const receipt = await runAction(root, {
      kind: 2,
      fields: { newPubSeed: fresh.key.pubSeed, newRoot: fresh.key.root },
      rows: [['Action', 'Rotate to a new key'], ['New key root', bytesToHex(fresh.key.root)]],
    });
    if (!receipt) return;
    state.session = fresh;
    emit();
    root.append(h('div', { class: 'note ok', text: 'Key rotated. Your previous kit is retired and can no longer sign. Keep the new kit.' }));
    await ctx.refreshVault();
  })().catch((e) => root.append(h('div', { class: 'note bad', text: errText(e) })));
}

export function parseTokens(text, vault) {
  const list = text.split(/[\s,]+/).filter(Boolean).map((t) => parseAddress(t, 'Token address'));
  const seen = new Set();
  for (const t of list) {
    if (isZeroAddress(t) || sameAddress(t, vault)) throw new Error(`${t} is not a token contract.`);
    if (seen.has(t.toLowerCase())) throw new Error(`${t} is listed twice.`);
    seen.add(t.toLowerCase());
  }
  return list;
}

export function renderMigrate(root, ctx) {
  root.append(h('h2', { text: 'Migrate' }),
    h('p', { class: 'lead', text: `Move all ${chain().currency} and the listed tokens to a brand-new vault with fresh keys. Uses one leaf of the current key.` }));
  if (refuseIfRetired(root)) return;
  const old = state.session;
  const s0 = stepBox('TOKENS', 'Tokens to move', `ERC-20 contract addresses, one per line. ${chain().currency} always moves. Tokens not listed stay behind.`);
  const ta = h('textarea', { class: 'mono-in', placeholder: '0x…', spellcheck: 'false', rows: 3 });
  const next = h('button', { class: 'pill', type: 'button', text: 'Continue' });
  s0.body.append(ta, h('div', { class: 'btns' }, next));
  root.append(s0.box);

  (async () => {
    let tokens; let infos;
    for (;;) {
      await waitClick(next);
      try {
        tokens = parseTokens(ta.value, old.kit.vault);
        infos = await Promise.all(tokens.map((t) => tokenInfo(rpcUrl(), t, old.kit.vault)));
        break;
      } catch (e) { s0.status('bad', errText(e)); }
    }
    ta.disabled = true; next.disabled = true;
    s0.box.classList.add('done');

    // Destination: a new V2 vault (default where deployed) or a new stage-1 vault. Either way the new kit(s) are
    // saved and the new vault deployed before the stage-1 key signs.
    const toV2 = await chooseDestination(root);
    let fresh; let newVault; let beforeSend;
    if (toV2) {
      const v = await newV2Vault(root, { what: 'new V2 vault' });
      await deployV2(root, v);
      newVault = v.vault;
      fresh = v2Session(v.mainKit, v.mainPassword, v.mainText);
      beforeSend = async () => { // the target must still be a V2 vault holding the new main key
        const st = await readVaultV2(rpcUrl(), newVault);
        if (st.mainKeyHash !== v.main.hash.toLowerCase()) throw new Error('The new vault no longer holds the new main key. Not sending.');
        if (st.pending.eta !== 0n) throw new Error('A recovery proposal is pending on the new vault. Not sending; cancel it first.');
      };
    } else {
      fresh = await newKeyAndKit(root, {
        title: 'Generate the new vault key',
        vaultFor: async (key) => {
          const v = await predictVault(rpcUrl(), net(), key.pubSeed, key.root);
          if (await hasCode(rpcUrl(), v)) throw new Error('A vault already exists for this key. Reload and retry.');
          return v;
        },
      });
      newVault = fresh.kit.vault;
      const d = stepBox('DEPLOY', 'Deploy the new vault', `Address ${newVault}`);
      const dep = h('button', { class: 'pill', type: 'button', text: 'Deploy new vault' });
      d.body.append(h('div', { class: 'btns' }, dep));
      root.append(d.box);
      for (;;) {
        await waitClick(dep);
        dep.disabled = true;
        try { await deployVault(newVault, fresh.key, d); break; } catch (e) { d.status('bad', errText(e)); dep.disabled = false; }
      }
      d.status('ok', 'New vault deployed and holds the new key.');
    }

    const eth = await getBalance(rpcUrl(), old.kit.vault);
    const receipt = await runAction(root, {
      kind: 3,
      fields: { newVault, tokens },
      rows: [
        ['Move everything to', newVault],
        [chain().currency, `${formatUnits(eth)} (all)`],
        ['Tokens', infos.length ? infos.map((t, i) => `${formatTokenAmount(t.balance, t.decimals, t.symbol)} (${tokens[i]})`).join(', ') : 'none'],
      ],
      extendKit: (k) => ({ ...k, migratedTo: newVault }),
      beforeSend,
    });
    if (!receipt) return;
    old.retired = `Migrated to ${newVault}. This kit is retired.`;
    emit();
    const openNew = h('button', { class: 'pill', type: 'button', text: 'Open the new vault' });
    root.append(h('div', { class: 'note ok', text: 'Migration confirmed. The old kit is retired.' }), h('div', { class: 'btns' }, openNew));
    await waitClick(openNew);
    state.session = fresh;
    emit();
    await ctx.refreshVault();
    ctx.go('deposit');
  })().catch((e) => root.append(h('div', { class: 'note bad', text: errText(e) })));
}

/** "Create a V2 vault and move everything there" (default where V2 is deployed) or a new stage-1 vault. */
async function chooseDestination(root) {
  if (!v2Ready()) return false;
  const s = stepBox('DESTINATION', 'Where to move', 'A V2 vault has a post-quantum main key (ML-DSA-65, no leaf limit) and a separate recovery key.');
  const v2 = h('input', { type: 'radio', name: 'dest', checked: true });
  const v1 = h('input', { type: 'radio', name: 'dest' });
  const go = h('button', { class: 'pill', type: 'button', text: 'Continue' });
  s.body.append(h('div', { class: 'radio' }, h('label', {}, v2, 'Create a V2 vault and move everything there'), h('label', {}, v1, 'A new stage-1 vault')),
    h('div', { class: 'btns' }, go));
  s.box.classList.add('hot');
  root.append(s.box);
  await waitClick(go);
  for (const el of s.body.querySelectorAll('input,button')) el.disabled = true;
  s.box.classList.replace('hot', 'done');
  return v2.checked;
}
