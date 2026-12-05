// Docs tab: what the contracts are, the published deployments, code hashes and gas.
// Everything numeric comes from ../proof.js, which is generated from deployments/*.json and gas/*.txt.
// Text only (textContent); no network requests.
import { PROOF } from '../proof.js';
import { h, note, stepBox } from './core.js';

const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const row = (k, v) => [h('dt', { text: k }), h('dd', { class: 'mono', text: v })];

export function renderDocs(root) {
  root.append(h('h2', { text: 'Docs' }),
    note('warn', PROOF.label.charAt(0).toUpperCase() + PROOF.label.slice(1) + '.'),
    h('p', { class: 'lead', text: 'A vault whose spending key uses hash-based one-time signatures (WOTS+ in a Merkle tree, w=16, height 10, keccak256, 1024 one-time leaves), designed to resist quantum attacks on ECDSA. It releases ETH and ERC-20 tokens only against such a signature. No admin, owner, proxy or upgrade function; the verifier is fixed at creation.' }));

  const dep = stepBox('DEPLOYMENTS', 'Contracts and code hashes', 'Code hash is keccak256 of the deployed runtime code. Compare it with what you see on a block explorer.');
  for (const n of PROOF.networks) {
    const title = n.chainId === 31337 ? 'Local reference deployment (anvil, deterministic)' : n.name;
    dep.body.append(h('h3', { text: `${title} (chain ID ${n.chainId})` }));
    if (!n.deployed) {
      dep.body.append(h('p', { class: 'lead', text: `Not deployed yet. Addresses will be published here from deployments/${n.chainId}.json.` }));
      continue;
    }
    dep.body.append(h('div', { class: 'confirm' }, h('dl', {},
      ...row('Factory', n.factory), ...row('Factory code hash', n.factoryCodeHash),
      ...row('Verifier', n.verifier), ...row('Verifier code hash', n.verifierCodeHash),
      ...row('Built from commit', n.commit))));
  }
  const gas = stepBox('GAS', 'Gas per action', 'Each action is measured in its own cold-state test (test/Gas.t.sol) on a local EVM; setup state is committed first. Execution gas is a gasleft() delta and excludes the 21,000 base cost and calldata. Approx. full transaction gas adds 21,000 plus calldata gas (4 per zero byte, 16 per non-zero byte). Real testnet costs can differ (for example L2 data fees).');
  const dl = h('dl', {}, ...PROOF.gas.flatMap((g) => row(g.label, `${fmt(g.exec)} execution, ${fmt(g.tx)} approx. full transaction`)), ...row('Verifier verify alone (median)', fmt(PROOF.verifierVerifyMedian)));
  gas.body.append(h('div', { class: 'confirm' }, dl));
  const dc = h('dl', {}, ...Object.entries(PROOF.deployCost).flatMap(([k, v]) => row(`${k} deployment`, `${fmt(v.cost)} gas, ${fmt(v.size)} bytes`)));
  gas.body.append(h('h3', { text: 'Deployment cost and size' }), h('div', { class: 'confirm' }, dc));
  const sec = stepBox('SAFETY', 'Before you use it',
    'Each leaf signs once; never sign from two copies of one key kit. Every signature saves a newer kit file: always open the kit file with the highest leaf number and keep older ones only as backups. '
    + 'The app never signs at or below the highest leaf the vault has used, but a newest revealed leaf whose transaction never landed, with nothing landed after it, cannot be seen on-chain: only the newest kit knows it. '
    + 'A vault address is valid only on the network it was made on (the chain ID is part of the address); never use a kit on another network. '
    + 'A signed action that never landed stays executable by anyone until the vault nonce moves; to cancel it, perform any other action. '
    + 'When rotating or migrating, keep every new kit until the vault shows its key. '
    + 'Keep the key kit and its password backed up in more than one place: there is no recovery. Rotate before the leaves run out. Use throwaway testnet funds only.');
  root.append(dep.box, gas.box, sec.box);
}
