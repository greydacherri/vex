// Deposit (address + copy + optional send from wallet) and Withdraw (ETH or ERC-20).
import { parseUnits, formatUnits, checkRecipient, parseAddress, isZeroAddress, sameAddress, formatTokenAmount } from '../lib/units.js';
import { tokenInfo, getBalance } from '../lib/vault.js';
import { state, h, chain, rpcUrl, cs, errText, stepBox, sendAndWait, runAction, LOW_LEAVES, confirmDecimals } from './core.js';
import { isV2, runActionV2 } from './core-v2.js';

export function renderDeposit(root, ctx) {
  const s = state.session;
  const vault = cs(s.kit.vault);
  const c = chain();
  root.append(h('h2', { text: 'Deposit' }),
    h('p', { class: 'lead', text: `Send ${c.currency} or ERC-20 tokens on ${c.name} (chain ${state.chainId}) to this address. Nothing else is needed.` }));
  root.append(h('div', { class: 'note warn', text: `This address is valid only on ${c.name} (chain ${state.chainId}). Never use this kit on another network: funds sent to this address on any other chain cannot be moved by it.` }));
  if (s.retired || s.kit.migratedTo) root.append(h('div', { class: 'note bad', text: 'This kit is retired. Do not deposit to a vault you are moving away from.' }));

  const a = stepBox('ADDRESS', 'Vault address');
  const copy = h('button', { class: 'pill ghost sm', type: 'button', text: 'Copy address' });
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(vault); a.status('ok', 'Copied. Check the first and last characters after pasting.'); } catch (e) { a.status('bad', errText(e)); }
  });
  a.body.append(h('p', { class: 'mono', text: vault }), h('div', { class: 'btns' }, copy));
  a.box.classList.add('hot');
  root.append(a.box);

  const w = stepBox('WALLET', `Send ${c.currency} from your wallet`, 'Optional: deposit directly from the connected wallet.');
  const amt = h('input', { type: 'text', inputmode: 'decimal', placeholder: '0.0' });
  const send = h('button', { class: 'pill', type: 'button', text: 'Send deposit' });
  w.body.append(h('label', { text: `Amount (${c.currency})` }), amt, h('div', { class: 'btns' }, send));
  root.append(w.box);
  send.addEventListener('click', async () => {
    send.disabled = true;
    try {
      const value = parseUnits(amt.value, 18);
      if (value === 0n) throw new Error('Amount must be more than zero.');
      await sendAndWait({ to: vault, value }, w);
      w.status('ok', `Deposited ${formatUnits(value)} ${c.currency}.`);
      amt.value = '';
      await ctx.refreshVault();
    } catch (e) {
      w.status('bad', errText(e));
    } finally {
      send.disabled = false;
    }
  });
}

export function renderWithdraw(root, ctx) {
  const s = state.session;
  const c = chain();
  const v2 = isV2(s);
  root.append(h('h2', { text: 'Withdraw' }),
    h('p', { class: 'lead', text: v2
      ? 'Each withdrawal is signed by your ML-DSA-65 main key. Your wallet only pays the gas; the vault checks the signature.'
      : 'Each withdrawal spends one one-time leaf of your key. Your wallet only pays the gas; the vault checks the signature.' }));
  if (s.retired) { root.append(h('div', { class: 'note bad', text: s.retired })); return; }
  const i = s.info;
  if (i && v2) root.append(h('p', { class: 'mono-l', text: `Vault balance ${formatUnits(i.balance)} ${c.currency}` }));
  if (i && !v2) {
    root.append(h('p', { class: 'mono-l', text: `Leaves left: ${i.left} of 1024 · vault balance ${formatUnits(i.balance)} ${c.currency}` }));
    if (i.left <= LOW_LEAVES) {
      root.append(h('div', { class: 'note warn' }, `Only ${i.left} leaves left. Leaf 1023 is reserved for rotation. `,
        h('button', { class: 'pill sm', type: 'button', text: 'Rotate key now', onclick: () => ctx.go('rotate') })));
    }
  }

  const f = stepBox('DETAILS', 'What to send');
  const ethR = h('input', { type: 'radio', name: 'asset', value: 'eth', checked: true });
  const tokR = h('input', { type: 'radio', name: 'asset', value: 'token' });
  const token = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… token contract', spellcheck: 'false' });
  const tokInfo = h('p', { class: 'mono-l' });
  const tokBox = h('div', { hidden: true }, h('label', { text: 'Token contract' }), token, tokInfo);
  const to = h('input', { type: 'text', class: 'mono-in', placeholder: '0x… recipient', spellcheck: 'false', autocomplete: 'off' });
  const amt = h('input', { type: 'text', inputmode: 'decimal', placeholder: '0.0' });
  const max = h('button', { class: 'pill ghost sm', type: 'button', text: 'Max' });
  const review = h('button', { class: 'pill', type: 'button', text: 'Review' });
  f.body.append(
    h('label', { text: 'Asset' }), h('div', { class: 'radio' }, h('label', {}, ethR, c.currency), h('label', {}, tokR, 'ERC-20 token')),
    tokBox, h('label', { text: 'Recipient' }), to, h('label', { text: 'Amount' }), h('div', { class: 'row' }, amt, max),
    h('div', { class: 'btns' }, review),
  );
  const flowEl = h('div');
  root.append(f.box, flowEl);

  let tok = null; // { address, decimals, symbol, balance }
  const isToken = () => tokR.checked;
  const syncAsset = () => { tokBox.hidden = !isToken(); };
  ethR.addEventListener('change', syncAsset);
  tokR.addEventListener('change', syncAsset);

  async function loadToken() {
    tok = null;
    tokInfo.textContent = '';
    const addr = parseAddress(token.value, 'Token address');
    if (isZeroAddress(addr) || sameAddress(addr, s.kit.vault)) throw new Error('That is not a token contract.');
    const t = await tokenInfo(rpcUrl(), addr, s.kit.vault);
    tok = { address: addr, ...t };
    tokInfo.textContent = t.decimals === null
      ? `${t.symbol} · unknown decimals (decimals() gave no valid answer) · vault holds ${formatTokenAmount(t.balance, null)}. This app cannot send it safely.`
      : `${t.symbol} · ${t.decimals} decimals · vault holds ${formatUnits(t.balance, t.decimals)}`;
    return tok;
  }
  token.addEventListener('change', () => loadToken().catch((e) => { tokInfo.textContent = errText(e); }));

  async function asset() {
    if (!isToken()) return { decimals: 18, symbol: c.currency, balance: await getBalance(rpcUrl(), s.kit.vault) };
    const t = tok && sameAddress(tok.address, token.value.trim()) ? tok : await loadToken();
    if (t.decimals === null) {
      throw new Error('The decimals of this token are unknown (its decimals() reverted or gave no valid answer), so an amount cannot be read safely. Not sending.');
    }
    return t;
  }

  max.addEventListener('click', async () => {
    try { const a = await asset(); amt.value = formatUnits(a.balance, a.decimals); } catch (e) { f.status('bad', errText(e)); }
  });

  review.addEventListener('click', async () => {
    f.status(null);
    review.disabled = true;
    try {
      const recipient = checkRecipient(to.value, s.kit.vault);
      const a = await asset();
      const amount = parseUnits(amt.value, a.decimals);
      if (amount === 0n) throw new Error('Amount must be more than zero.');
      if (amount > a.balance) throw new Error(`The vault holds only ${formatUnits(a.balance, a.decimals)} ${a.symbol}.`);
      if (isToken() && sameAddress(recipient, a.address)) throw new Error('Refusing to send tokens to the token contract itself.');
      if (isToken()) { f.status('info', 'Checking the token through your wallet…'); await confirmDecimals(a.address, a.decimals); f.status(null); }
      flowEl.replaceChildren();
      for (const el of f.body.querySelectorAll('input,button')) el.disabled = true;
      const rows = [
        ['Send', isToken() ? `${formatUnits(amount, a.decimals)} ${a.symbol} (${amount} base units, ${a.decimals} decimals)` : `${formatUnits(amount, a.decimals)} ${a.symbol}`],
        ['To', recipient],
        ...(isToken() ? [['Token contract', a.address]] : []),
      ];
      const kind = isToken() ? 1 : 0;
      const fields = isToken() ? { token: a.address, to: recipient, amount } : { to: recipient, amount };
      const receipt = await (v2 ? runActionV2 : runAction)(flowEl, { kind, fields, rows });
      if (receipt) {
        await ctx.refreshVault();
        flowEl.prepend(h('div', { class: 'note ok', text: `Sent ${formatUnits(amount, a.decimals)} ${a.symbol} to ${recipient}.` }));
        amt.value = '';
      }
    } catch (e) {
      f.status('bad', errText(e));
    } finally {
      for (const el of f.body.querySelectorAll('input,button')) el.disabled = false;
      review.disabled = false;
    }
  });
}
