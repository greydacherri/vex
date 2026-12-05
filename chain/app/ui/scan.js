// Scan tab: has this address already revealed its public key? Results are written with textContent only.
import { SCAN_RPCS } from '../config.js';
import { scanEvm, scanBtc, detectKind, ScanInputError } from '../lib/scan.js';
import { h, note, errText, stepBox } from './core.js';

const BTC_REASON = {
  taproot: 'Taproot (bc1p) addresses publish the public key in the address itself. Exposed.',
  spent: 'This address has spent outputs, so its public key has been revealed on-chain. Exposed.',
  'unspent-hash': 'No spent outputs. Only a hash of the key is public so far (reusing the address would expose it).',
};

export function renderScan(root) {
  root.append(h('h2', { text: 'Exposure scan' }),
    h('p', { class: 'lead', text: 'Check whether an address has already revealed its public key on-chain. An EVM account with a nonce above 0 has sent a transaction, which exposes its key.' }));
  const s = stepBox('SCAN', 'Address');
  const input = h('input', { type: 'text', spellcheck: 'false', autocomplete: 'off', placeholder: '0x… or 1… / 3… / bc1q… / bc1p…' });
  const go = h('button', { class: 'pill', type: 'submit', text: 'Scan' });
  const out = h('div');
  const form = h('form', {}, h('label', { text: 'EVM or Bitcoin address' }), input, h('div', { class: 'btns' }, go));
  s.body.append(form, out);
  root.append(s.box,
    note('info', 'Privacy note: the RPC provider sees your IP and the address you check.'),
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
          : note(r.exposed ? 'bad' : 'ok', `${r.name}: nonce ${r.nonce}. ${r.exposed ? 'Exposed: this address has sent transactions.' : 'Not exposed: no transactions sent.'}`))));
      } else {
        const r = await scanBtc(v);
        out.append(note(r.exposed ? 'bad' : 'ok', `Bitcoin: ${BTC_REASON[r.reason]}`));
      }
      s.status(null);
    } catch (e) {
      s.status(e instanceof ScanInputError ? 'bad' : 'warn', errText(e));
    } finally {
      go.disabled = false;
    }
  });
}
