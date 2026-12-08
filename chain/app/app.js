// Vex app: bootstrap, network/wallet header, tab routing and the open-vault bar.
// Screens live in ui/*.js.
import { CHAINS, DEFAULT_CHAIN } from './config.js';
import * as wallet from './lib/wallet.js';
import { nextLeaf, leavesLeft, ROTATE_KEY, LeafExhaustedError } from './lib/signer.js';
import { readVault, getBalance, isLeafUsed } from './lib/vault.js';
import { formatUnits } from './lib/units.js';
import { state, emit, h, chain, rpcUrl, short, cs, errText, explorerLink, LOW_LEAVES, STALE_KIT, isStaleKit } from './ui/core.js';
import { renderCreate } from './ui/create.js';
import { renderOpen } from './ui/open.js';
import { renderDeposit, renderWithdraw } from './ui/funds.js';
import { renderRotate, renderMigrate } from './ui/keys.js';
import { renderScan } from './ui/scan.js';
import { renderDocs } from './ui/docs.js';
import { isV2, readV2Info, pendingStatus } from './ui/core-v2.js';
import { renderSettings, renderCancel } from './ui/settings.js';
import { renderUnfreeze, FROZEN_TEXT } from './ui/roles-settings.js';
import { renderSpend } from './ui/spend.js';
import { renderSentinel } from './ui/sentinel.js';
import { renderRecovery } from './ui/recovery.js';
import { renderGuardian } from './ui/guardian.js';
import { renderMigrateV2 } from './ui/migrate-v2.js';
import { shortHash, sourceLabel, guardiansEnabled, mainKeyReplaced } from './lib/v2view.js';
import { rolesActiveText } from './lib/roles-view.js';

const SCREENS = {
  create: renderCreate, open: renderOpen, deposit: renderDeposit,
  withdraw: renderWithdraw, rotate: renderRotate, scan: renderScan, docs: renderDocs,
  migrate: (root, ctx) => (isV2() ? renderMigrateV2 : renderMigrate)(root, ctx),
  settings: renderSettings, cancel: renderCancel, recovery: renderRecovery, guardian: renderGuardian,
  spend: renderSpend, sentinel: renderSentinel, unfreeze: renderUnfreeze,
};
/** Screens that work without an open vault. */
const OPEN_SCREENS = ['create', 'open', 'scan', 'docs', 'recovery', 'guardian', 'spend', 'sentinel'];
const $ = (id) => document.getElementById(id);

// ----------------------------------------------------------------- vault status

/** Refresh on-chain facts about the open vault into state.session.info. */
export async function refreshVault() {
  const s = state.session;
  if (!s) return;
  if (isV2(s)) { // V2: re-read everything, including any pending recovery (shown in the banner)
    const info = await readV2Info(s.kit.vault);
    if (state.session !== s) return;
    s.info = info;
    // Rotated in another tab, or a recovery finalized: this kit can no longer sign. Main-key actions check s.retired.
    const replaced = mainKeyReplaced(s.main.hash, info.mainKeyHash);
    const newly = replaced && !s.retired;
    if (newly) s.retired = replaced;
    emit();
    if (newly) route(true); // re-render the current screen without its main-key actions
    return;
  }
  const url = rpcUrl();
  const [st, bal] = await Promise.all([readVault(url, s.kit.vault), getBalance(url, s.kit.vault)]);
  let next = null;
  try {
    next = await nextLeaf(s.kit, (l) => isLeafUsed(url, s.kit.vault, l), { kind: ROTATE_KEY, highestOnchainUsed: st.highestUsed });
  } catch (e) {
    if (!(e instanceof LeafExhaustedError)) throw e;
  }
  s.info = {
    ...st, balance: bal, nextLeaf: next,
    left: next === null ? 0 : leavesLeft(s.kit, next - 1),
  };
  emit();
}

function renderVaultbar() {
  const bar = $('vaultbar');
  const s = state.session;
  bar.hidden = !s;
  if (!s) return;
  const i = s.info;
  if (isV2(s)) { renderVaultbarV2(bar, s); return; }
  const close = h('button', { class: 'pill ghost sm', type: 'button', text: 'Close vault', onclick: () => { state.session = null; emit(); location.hash = '#open'; } });
  const refresh = h('button', { class: 'pill ghost sm', type: 'button', text: 'Refresh', onclick: () => refreshVault().catch((e) => alertBar(errText(e))) });
  bar.replaceChildren(
    kv('Vault', explorerLink('address', cs(s.kit.vault)), true),
    kv('Balance', i ? `${formatUnits(i.balance)} ${chain().currency}` : '…'),
    kv('Leaves left', i ? `${i.left} / 1024` : '…'),
    kv('Next leaf', i ? (i.nextLeaf === null ? 'none' : String(i.nextLeaf)) : '…'),
    kv('Nonce / key epoch', i ? `${i.nonce} / ${i.epoch}` : '…'),
  );
  bar.classList.toggle('hot', !s.retired);
  if (s.retired) bar.append(h('div', { class: 'kv wide' }, h('div', { class: 'note bad', text: s.retired })));
  else if (i && isStaleKit(s.kit, i.highestUsed)) bar.append(h('div', { class: 'kv wide' }, h('div', { class: 'note bad', text: STALE_KIT(i.highestUsed, s.kit.nextLeaf) })));
  else if (s.kit.migratedTo) bar.append(h('div', { class: 'kv wide' }, h('div', { class: 'note warn', text: `This kit was used to migrate to ${cs(s.kit.migratedTo)}. Prefer the new vault's kit.` })));
  else if (i && i.left <= LOW_LEAVES) {
    bar.append(h('div', { class: 'kv wide' }, h('div', { class: 'note warn' },
      `Only ${i.left} one-time leaves left. Rotate to a fresh key soon. `, h('a', { href: '#rotate', text: 'Rotate key' }))));
  }
  bar.append(h('div', { class: 'actions' }, refresh, close));
}

const kv = (k, v, wide) => h('div', { class: `kv${wide ? ' wide' : ''}` }, h('span', { class: 'mono-l', text: k }), h('b', {}, v));
const barButtons = () => h('div', { class: 'actions' },
  h('button', { class: 'pill ghost sm', type: 'button', text: 'Refresh', onclick: () => refreshVault().catch((e) => alertBar(errText(e))) }),
  h('button', { class: 'pill ghost sm', type: 'button', text: 'Close vault', onclick: () => { state.session = null; emit(); location.hash = '#open'; } }));

function renderVaultbarV2(bar, s) {
  const i = s.info;
  bar.replaceChildren(
    kv('V2 vault', explorerLink('address', cs(s.kit.vault)), true),
    kv('Balance', i ? `${formatUnits(i.balance)} ${chain().currency}` : '…'),
    kv('Main key (ML-DSA-65)', shortHash(s.main.hash)),
    kv('Guardians', i ? (guardiansEnabled(i.guardians) ? '3 (ordinary wallets)' : 'none') : '…'),
    kv('Recovery leaves used', i ? `${i.recHighestUsed + 1} / 1024` : '…'),
    kv('Nonce', i ? String(i.nonce) : '…'),
    kv('Frozen', i ? (i.frozen === null ? 'n/a' : i.frozen ? 'YES (sentinel)' : 'no') : '…'),
    kv('Roles', i ? (i.roles == null ? 'n/a' : rolesActiveText(i.roles) || 'none') : '…'),
  );
  bar.classList.toggle('hot', !s.retired);
  if (s.retired) bar.append(h('div', { class: 'kv wide' }, h('div', { class: 'note bad', text: s.retired })));
  const active = i && rolesActiveText(i.roles);
  if (active) {
    bar.append(h('div', { class: 'kv wide' }, h('div', { class: 'note warn' },
      `Roles active: ${active}. They are ordinary wallets, and a new main key (recovery or rotation) does not change them: review them in `,
      h('a', { href: '#settings', text: 'Settings' }), '.')));
  }
  bar.append(barButtons());
}

/** Pending-recovery banner: shown on every screen while the open V2 vault has pending.eta != 0. */
function renderBanner() {
  const el = $('recbanner');
  const s = state.session;
  if (isV2(s) && s.info && mainKeyReplaced(s.main.hash, s.info.mainKeyHash)) {
    el.hidden = false;
    el.replaceChildren(h('h3', { text: 'Main key replaced' }),
      h('p', { text: mainKeyReplaced(s.main.hash, s.info.mainKeyHash) }),
      h('dl', {}, h('dt', { text: 'Vault main key now' }), h('dd', { class: 'mono', text: s.info.mainKeyHash }),
        h('dt', { text: 'Your kit key' }), h('dd', { class: 'mono', text: s.main.hash })),
      h('p', { text: 'Main-key actions are disabled for this kit. Open the kit of the current main key, or close this vault.' }));
    return;
  }
  const st = isV2(s) ? pendingStatus(s.info) : { pending: false };
  el.hidden = !st.pending;
  if (!st.pending) { el.replaceChildren(); return; }
  const p = s.info.pending;
  const cancel = h('button', { class: 'pill sm', type: 'button', text: 'Cancel recovery', onclick: () => { location.hash = '#cancel'; } });
  el.replaceChildren(
    h('h3', { text: 'Recovery pending: someone proposed a new main key for this vault' }),
    h('dl', {},
      h('dt', { text: 'New main key' }), h('dd', { class: 'mono', text: shortHash(p.newMainKeyHash) }),
      h('dt', { text: 'Proposed by' }), h('dd', { text: sourceLabel(p.source) }),
      h('dt', { text: 'Status' }), h('dd', { text: st.text })),
    h('p', { text: st.ready
      ? 'The 48-hour delay is over: anyone can now finalize it, and then your current main key stops working. If you did not start this, cancel it now.'
      : 'If you did not start this, cancel it with your main key before the time runs out. After that, anyone can finalize it and your current main key stops working.' }),
    s.retired ? h('p', { class: 'mono-l', text: 'This kit is not the current main key, so it cannot cancel.' }) : h('div', { class: 'btns' }, cancel),
  );
}

/** Frozen banner: on every screen while the open V2 vault is frozen, with Unfreeze when this kit is the main key. */
function renderFrozenBanner() {
  const el = $('frozenbanner');
  const s = state.session;
  const frozen = isV2(s) && s.info && s.info.frozen === true;
  el.hidden = !frozen;
  if (!frozen) { el.replaceChildren(); return; }
  const unfreeze = h('button', { class: 'pill sm', type: 'button', text: 'Unfreeze', onclick: () => { location.hash = '#unfreeze'; } });
  el.replaceChildren(h('h3', { text: FROZEN_TEXT }),
    h('p', { text: 'Every outgoing transfer is refused until then: main-key withdrawals and Migrate, the daily key and all agents. Settings changes, recovery and guardians still work.' }),
    s.retired ? h('p', { class: 'mono-l', text: 'This kit is not the current main key, so it cannot unfreeze.' }) : h('div', { class: 'btns' }, unfreeze));
}

function alertBar(text) {
  $('vaultbar').append(h('div', { class: 'kv wide' }, h('div', { class: 'note bad', text })));
}

// ----------------------------------------------------------------- header

function renderHeader() {
  const c = CHAINS[state.chainId];
  const note = $('chainNote');
  note.hidden = !!c.factory && !c.mainnet;
  note.textContent = !c.factory ? `Vex is not deployed on ${c.name} yet. Choose another network.`
    : c.mainnet ? `${c.name} uses real funds. The Vex contracts are not audited and cannot be fixed once deployed: a bug can lose what is in a vault for good. Only deposit amounts you can afford to lose.` : '';
  const btn = $('connect');
  btn.textContent = state.account ? short(state.account) : 'Connect wallet';
  for (const a of document.querySelectorAll('#tabs a.needs-vault')) a.classList.toggle('disabled', !state.session);
  for (const a of document.querySelectorAll('#tabs a.needs-v1')) a.hidden = isV2();
  for (const a of document.querySelectorAll('#tabs a.needs-v2')) a.hidden = !isV2();
}

function setupHeader() {
  const sel = $('chain');
  // testnets first, then Robinhood Chain, the other mainnets, local anvil last (numeric keys would otherwise sort
  // the mainnet IDs and 31337 first)
  const rank = ([id, c]) => (id === '31337' ? 3 : id === '4663' ? 1 : c.mainnet ? 2 : 0);
  for (const [id, c] of Object.entries(CHAINS).sort((a, b) => rank(a) - rank(b))) {
    sel.append(h('option', { value: id, text: `${c.name}${c.factory ? '' : ' (not deployed yet)'}` }));
  }
  const saved = Number(sessionStorage.getItem('vex.chain'));
  state.chainId = CHAINS[saved] ? saved : DEFAULT_CHAIN;
  sel.value = String(state.chainId);
  sel.addEventListener('change', () => {
    if (state.session && !confirm('Switching network closes the open vault. Continue?')) { sel.value = String(state.chainId); return; }
    state.chainId = Number(sel.value);
    sessionStorage.setItem('vex.chain', sel.value);
    state.session = null;
    emit();
    route(true);
  });
  $('connect').addEventListener('click', async () => {
    try {
      state.account = await wallet.connect();
      if ((await wallet.walletChainId()) !== state.chainId) await wallet.switchChain(state.chainId);
    } catch (e) {
      alert(errText(e));
    }
    emit();
  });
  // Wallet picker: shown when more than one wallet announced itself (EIP-6963), e.g. OKX Wallet next to MetaMask.
  const wsel = $('walletSel');
  const fillWallets = () => {
    const list = wallet.wallets();
    wsel.replaceChildren(...list.map((w) => h('option', { value: w.id, text: w.name })));
    const cur = wallet.chosenWallet();
    if (cur) wsel.value = cur;
    wsel.hidden = $('walletSelL').hidden = list.length < 2;
  };
  wsel.addEventListener('change', () => {
    try { wallet.chooseWallet(wsel.value); } catch (e) { alert(errText(e)); }
    state.account = null;
    emit();
  });
  wallet.onWalletsChange(fillWallets);
  fillWallets();
  wallet.onChange(async () => {
    try {
      const accts = await wallet.provider().request({ method: 'eth_accounts' });
      state.account = accts[0] || null;
    } catch { state.account = null; }
    emit();
  });
}

// ----------------------------------------------------------------- routing

let current = null;
function route(force = false) {
  let name = location.hash.slice(1) || 'create';
  if (!SCREENS[name]) name = 'create';
  if (!state.session && !OPEN_SCREENS.includes(name)) name = 'open';
  if (isV2() && name === 'rotate') name = 'settings';
  if (state.session && !isV2() && (name === 'settings' || name === 'cancel' || name === 'unfreeze')) name = 'rotate';
  if (name === current && !force) return;
  current = name;
  for (const a of document.querySelectorAll('#tabs a')) a.classList.toggle('active', a.dataset.screen === name);
  for (const sec of document.querySelectorAll('.screen')) sec.hidden = sec.id !== `screen-${name}`;
  const sec = $(`screen-${name}`);
  sec.replaceChildren();
  SCREENS[name](sec, { refreshVault, go: (n) => { location.hash = `#${n}`; route(true); } });
  if (isV2()) refreshVault().catch((e) => alertBar(errText(e))); // every V2 screen starts from fresh vault state
}

state.listeners.add(renderHeader);
state.listeners.add(renderVaultbar);
state.listeners.add(renderBanner);
state.listeners.add(renderFrozenBanner);
let hadSession = false;
state.listeners.add(() => { // re-route when a vault is opened or closed
  if (!!state.session !== hadSession) { hadSession = !!state.session; if (!state.session) route(true); }
});

// V2: keep the banner's countdown current, and re-read the vault every minute.
let ticks = 0;
setInterval(() => {
  if (!isV2()) return;
  ticks += 1;
  if (ticks % 4 === 0) refreshVault().catch(() => {});
  else if (pendingStatus(state.session.info).pending) renderBanner();
}, 15000);

setupHeader();
window.addEventListener('hashchange', () => route());
emit();
route(true);
