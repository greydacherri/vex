// Scan tab: has this address already revealed its public key? Results are written with textContent only.
import { SCAN_RPCS } from '../config.js';
import { scanEvm, scanBtc, detectKind, ScanInputError } from '../lib/scan.js';
import { h, note, errText, stepBox } from './core.js';

const BTC_REASON = {
  taproot: 'Taproot (bc1p) addresses publish the public key in the address itself. Exposed.',
  spent: 'This address has spent outputs, so its public key has been revealed on-chain. Exposed.',
  'unspent-hash': 'No spent outputs seen on-chain, so only a hash of the key is public there. Spending from this address (or from any address reusing its key) exposes the key, and so does any off-chain message signature (for example "sign message") made with it.',
};

export function renderScan(root) {
  root.append(h('h2', { text: 'Exposure scan' }),
    h('p', { class: 'lead', text: 'Check whether an address has already revealed its public key on-chain. An EVM account with a nonce above 0 has sent a transaction, which exposes its key. A clean result covers on-chain transactions only: any off-chain signature (permit, sign-in, personal_sign, EIP-7702 authorization) also exposes the key and cannot be seen here.' }));
  const s = stepBox('SCAN', 'Address');
  const input = h('input', { type: 'text', spellcheck: 'false', autocomplete: 'off', placeholder: '0x… or 1… / 3… / bc1q… / bc1p…' });
  const go = h('button', { class: 'pill', type: 'submit', text: 'Scan' });
  const out = h('div');
  const form = h('form', {}, h('label', { text: 'EVM or Bitcoin address' }), input, h('div', { class: 'btns' }, go));
  s.body.append(form, out);
  root.append(s.box,
    note('info', `Privacy note: every provider queried sees your IP and the address you check. EVM addresses go to ${SCAN_RPCS.map((r) => new URL(r.url).host).join(', ')}; Bitcoin addresses go to mempool.space.`),
    note('info', 'Bitcoin input is checked for character set and length only, not the full checksum.'));

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    out.replaceChildren();
    s.status(null);
    const v = input.value.trim();
    const kind = detectKind(v);
    if (!kind) { s.status('bad', 'Not a recognised EVM (0x…) or Bitcoin mainnet (1…, 3…, bc1q…, bc1p…) address.'); return; }
    go.disabled = true;
    s.status('info', 'Checking…');
    try {
      if (kind === 'evm') {
        const rows = await scanEvm(v, SCAN_RPCS);
        out.append(...rows.map((r) => (r.error
          ? note('warn', `${r.name}: could not check (${r.error})`)
          : note(r.exposed ? 'bad' : 'info', `${r.name}: nonce ${r.nonce}. ${r.exposed ? 'Exposed: this address has sent transactions.' : 'No transactions sent from this address. Any off-chain signature would also have exposed its public key.'}`))));
      } else {
        const r = await scanBtc(v);
        out.append(note(r.exposed ? 'bad' : 'info', `Bitcoin: ${BTC_REASON[r.reason]}`));
      }
      s.status(null);
    } catch (e) {
      s.status(e instanceof ScanInputError ? 'bad' : 'warn', errText(e));
    } finally {
      go.disabled = false;
    }
  });
}
