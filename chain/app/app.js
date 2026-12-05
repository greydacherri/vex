// QVAULT Chain app: bootstrap, network/wallet header, tab routing and the open-vault bar.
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

const SCREENS = {
  create: renderCreate, open: renderOpen, deposit: renderDeposit,
  withdraw: renderWithdraw, rotate: renderRotate, migrate: renderMigrate, scan: renderScan,
  docs: renderDocs,
};
const $ = (id) => document.getElementById(id);

// ----------------------------------------------------------------- vault status

/** Refresh on-chain facts about the open vault into state.session.info. */
export async function refreshVault() {
  const s = state.session;
  if (!s) return;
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
  const kv = (k, v, wide) => h('div', { class: `kv${wide ? ' wide' : ''}` }, h('span', { class: 'mono-l', text: k }), h('b', {}, v));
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

function alertBar(text) {
  $('vaultbar').append(h('div', { class: 'kv wide' }, h('div', { class: 'note bad', text })));
}

// ----------------------------------------------------------------- header

function renderHeader() {
  const c = CHAINS[state.chainId];
  const note = $('chainNote');
  note.hidden = !!c.factory;
  note.textContent = c.factory ? '' : `QVAULT is not deployed on ${c.name} yet. Choose another network.`;
  const btn = $('connect');
  btn.textContent = state.account ? short(state.account) : 'Connect wallet';
  for (const a of document.querySelectorAll('#tabs a.needs-vault')) a.classList.toggle('disabled', !state.session);
}

function setupHeader() {
  const sel = $('chain');
  // testnets first, local anvil last (numeric keys would otherwise sort 31337 first)
  for (const [id, c] of Object.entries(CHAINS).sort(([a], [b]) => (a === '31337') - (b === '31337'))) {
    sel.append(h('option', { value: id, text: `${c.name}${c.factory ? '' : ' (not deployed yet)'}` }));
  }
  const saved = Number(sessionStorage.getItem('qvault.chain'));
  state.chainId = CHAINS[saved] ? saved : DEFAULT_CHAIN;
  sel.value = String(state.chainId);
  sel.addEventListener('change', () => {
    if (state.session && !confirm('Switching network closes the open vault. Continue?')) { sel.value = String(state.chainId); return; }
    state.chainId = Number(sel.value);
    sessionStorage.setItem('qvault.chain', sel.value);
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
  if (!state.session && !['create', 'open', 'scan', 'docs'].includes(name)) name = 'open';
  if (name === current && !force) return;
  current = name;
  for (const a of document.querySelectorAll('#tabs a')) a.classList.toggle('active', a.dataset.screen === name);
  for (const sec of document.querySelectorAll('.screen')) sec.hidden = sec.id !== `screen-${name}`;
  const sec = $(`screen-${name}`);
  sec.replaceChildren();
  SCREENS[name](sec, { refreshVault, go: (n) => { location.hash = `#${n}`; route(true); } });
}

state.listeners.add(renderHeader);
state.listeners.add(renderVaultbar);
let hadSession = false;
state.listeners.add(() => { // re-route when a vault is opened or closed
  if (!!state.session !== hadSession) { hadSession = !!state.session; if (!state.session) route(true); }
});

setupHeader();
window.addEventListener('hashchange', () => route());
emit();
route(true);
