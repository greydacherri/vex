// Migrate a V2 vault: move all ETH and the listed tokens to a brand-new V2 vault. The new main and recovery kits
// are saved and the new vault created before the main key signs. Refused while a recovery proposal is pending,
// checked at signing time AND again right before the broadcast (Migrate does not clear a pending proposal).
import { KIND_V2 } from '../lib/abi.js';
import { getBalance, tokenInfo } from '../lib/vault.js';
import { formatUnits, formatTokenAmount } from '../lib/units.js';
import { state, emit, h, chain, rpcUrl, errText, stepBox, waitClick } from './core.js';
import { LABEL, v2Session, readV2Info, pendingStatus, runActionV2, noPendingRecovery } from './core-v2.js';
import { newV2Vault, deployV2 } from './create-v2.js';
import { parseTokens } from './keys.js';

export function renderMigrateV2(root, ctx) {
  root.append(h('h2', { text: 'Migrate' }), h('div', { class: 'note warn', text: `Vex V2 is ${LABEL}.` }),
    h('p', { class: 'lead', text: 'Move all ETH and the listed tokens to a brand-new V2 vault with fresh main and recovery keys. One main-key action.' }));
  const old = state.session;
  if (old.retired) { root.append(h('div', { class: 'note bad', text: old.retired })); return; }
  (async () => {
    old.info = await readV2Info(old.kit.vault);
    emit();
    if (pendingStatus(old.info).pending) {
      root.append(h('div', { class: 'note bad' }, 'A recovery proposal is pending on this vault, and migrating would not stop it. Cancel it first: ',
        h('a', { href: '#cancel', text: 'Cancel recovery' }), '.'));
      return;
    }
    const s0 = stepBox('TOKENS', 'Tokens to move', 'ERC-20 contract addresses, one per line. ETH always moves. Tokens not listed stay behind.');
    const ta = h('textarea', { class: 'mono-in', placeholder: '0x…', spellcheck: 'false', rows: 3 });
    const next = h('button', { class: 'pill', type: 'button', text: 'Continue' });
    s0.body.append(ta, h('div', { class: 'btns' }, next));
    root.append(s0.box);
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

    const v = await newV2Vault(root, { what: 'new vault' });
    await deployV2(root, v);
    const eth = await getBalance(rpcUrl(), old.kit.vault);
    const receipt = await runActionV2(root, {
      kind: KIND_V2.Migrate, fields: { newVault: v.vault, tokens },
      rows: [
        ['Move everything to', v.vault],
        [chain().currency, `${formatUnits(eth)} (all)`],
        ['Tokens', infos.length ? infos.map((t, i) => `${formatTokenAmount(t.balance, t.decimals, t.symbol)} (${tokens[i]})`).join(', ') : 'none'],
        ['Roles', 'The old vault keeps its daily key, agents and sentinel (they could still spend anything sent to it later). '
          + 'The new vault starts with none: set them again there. Do not deposit to the old address.'],
      ],
      beforeSend: () => noPendingRecovery(old.kit.vault),
    });
    if (!receipt) return;
    old.retired = `Migrated to ${v.vault}. This vault is empty; its kits are retired.`;
    emit();
    const openNew = h('button', { class: 'pill', type: 'button', text: 'Open the new vault' });
    root.append(h('div', { class: 'note ok', text: 'Migration confirmed. Keep the new main and recovery kits. The new vault has no daily key, agents or sentinel yet: set them again in Settings if you want them. Do not deposit to the old address.' }), h('div', { class: 'btns' }, openNew));
    await waitClick(openNew);
    state.session = v2Session(v.mainKit, v.mainPassword, v.mainText);
    emit();
    await ctx.refreshVault();
    ctx.go('deposit');
  })().catch((e) => root.append(h('div', { class: 'note bad', text: errText(e) })));
}
