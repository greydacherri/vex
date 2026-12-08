// Docs tab: what the contracts are, the published deployments, code hashes and gas.
// Everything numeric comes from ../proof.js, which is generated from deployments/*.json and gas/*.txt.
// Text only (textContent); no network requests.
import { PROOF } from '../proof.js';
import { h, note, stepBox } from './core.js';

const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const row = (k, v) => [h('dt', { text: k }), h('dd', { class: 'mono', text: v })];

export function renderDocs(root) {
  root.append(h('h2', { text: 'Docs' }),
    h('p', { class: 'lead', text: 'A vault whose spending key uses hash-based one-time signatures (WOTS+ in a Merkle tree, w=16, height 10, keccak256, 1024 one-time leaves), designed to resist quantum attacks on ECDSA. It releases the native coin (ETH, BNB or POL) and ERC-20 tokens only against such a signature. No admin, owner, proxy or upgrade function; the verifier is fixed at creation.' }));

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
      ...(n.factoryV2 ? [...row('VexFactoryV2', n.factoryV2), ...row('VexFactoryV2 code hash', n.factoryV2CodeHash), ...row('ML-DSA-65 verifier', n.mlDsaVerifier), ...row('ML-DSA-65 verifier code hash', n.mlDsaVerifierCodeHash)] : []),
      ...row('Built from commit', n.commit))));
  }
  const gas = stepBox('GAS', 'Gas per action', 'Each action is measured in its own cold-state test (test/Gas.t.sol) on a local EVM; setup state is committed first. Execution gas is the gas of a nested call and excludes the 21,000 base cost and calldata. Approx. full transaction gas is 21,000 plus the larger of (calldata gas + execution gas) and the EIP-7623 calldata floor (calldata gas: 4 per zero byte, 16 per non-zero byte). Stages 2 and 3 are measured on the canonical default-profile contracts. The approx. full transaction figure counts the 2,600 cold-account charge for the contract called, which a real transaction does not pay, and ignores access lists and refunds. Real testnet costs can differ (for example L2 data fees).');
  gas.body.append(h('h3', { text: 'Stage 1' }));
  const dl = h('dl', {}, ...PROOF.gas.flatMap((g) => row(g.label, `${fmt(g.exec)} execution, ${fmt(g.tx)} approx. full transaction`)), ...row('Verifier verify alone (median)', fmt(PROOF.verifierVerifyMedian)));
  gas.body.append(h('div', { class: 'confirm' }, dl));
  const dl2 = h('dl', {}, ...PROOF.gasV2.flatMap((g) => row(g.label, `${fmt(g.exec)} execution, ${fmt(g.tx)} approx. full transaction`)));
  const dl3 = h('dl', {}, ...PROOF.gasV3.flatMap((g) => row(g.label, `${fmt(g.exec)} execution, ${fmt(g.tx)} approx. full transaction`)));
  gas.body.append(h('h3', { text: 'Stage 2 (VexV2: ML-DSA-65 main key)' }), h('div', { class: 'confirm' }, dl2),
    h('h3', { text: 'Stage 3 (roles)' }), h('div', { class: 'confirm' }, dl3),
    h('p', { class: 'lead', text: 'Registering a main key in the ML-DSA verifier costs about 13.9M gas, once per key. Every transaction fits the per-transaction cap of 16,777,216 gas.' }));
  const dc = h('dl', {}, ...Object.entries(PROOF.deployCost).flatMap(([k, v]) => row(`${k} deployment`, `${fmt(v.cost)} gas, ${fmt(v.size)} bytes`)));
  gas.body.append(h('h3', { text: 'Deployment cost and size' }), h('div', { class: 'confirm' }, dc));
  const v = PROOF.vendored.verifier;
  const v2 = stepBox('V2', 'V2 in plain words',
    'Main key: ML-DSA-65 (FIPS 204), designed to resist quantum attacks, not a guarantee. '
    + 'Recovery key: hash-based; keep it offline; each proposal uses one leaf. A mined proposal with a valid signature always spends its leaf, also when the vault makes no proposal (for example one is already pending). A recovery key belongs to one vault: the app makes a fresh one for every vault and every replacement, and a kit must never be copied to another vault. Always open the newest recovery kit file and keep only that one: if a proposal was dropped or never mined, its signature may be public while the chain does not mark the leaf used, and an older copy could sign again with that leaf, which can let an attacker forge a recovery proposal. '
    + 'The recovery kit is as powerful as the main kit: with it and its password, anyone can take over the vault 48 hours after proposing, unless the main key cancels. Store it as carefully. '
    + 'Recovery helps with a lost main key (or one leaked but not yet used), not a stolen one: whoever uses a stolen main key can empty the vault at once and cancel any recovery. '
    + 'Guardians are ordinary (non-post-quantum) wallets; two of three must approve. '
    + 'Every key change by recovery or guardians waits 48 hours, and the main key can cancel it. '
    + 'Replacing the recovery key, replacing the guardians or rotating the main key cancels a pending recovery; Migrate does not (the app blocks it while one is pending). '
    + 'A signed action that never landed stays valid until another action uses that nonce. '
    + 'If the main key is lost, the vault is only as safe as the weaker of the recovery key and the guardian pair. '
    + 'Never re-install an old main key: finalizing a recovery does not move the nonce, so its unsent signed actions at the current nonce would become valid again. '
    + 'Registering a main key costs about 13.9M gas, once per key.');
  v2.body.append(h('p', { class: 'lead', text: `The ML-DSA verifier library is unaudited third-party code: ${v.upstream} at commit ${v.commit} (tag ${v.tag}), licence ${v.licence}. The app signs with ${PROOF.vendored.app.map((x) => `${x.name} ${x.version} (${x.licence})`).join(', ')}.` }));
  const roles = stepBox('ROLES', 'Stage 3 roles in plain words',
    'The daily key, agent keys and sentinel are ordinary wallets (normal ECDSA addresses), not post-quantum. Their power is capped by limits the main key sets, and the main key can revoke or replace each of them. Limits are per token and per UTC calendar day (not a rolling 24 hours: up to twice a limit can be spent within minutes around midnight UTC), with no price oracle: a limit is an amount of that token (ETH or an ERC-20), not a dollar value.');
  roles.body.append(
    h('p', { class: 'lead', text: 'Daily key: optional, off by default. An ordinary wallet that may spend up to a per-token limit each UTC day. If it is stolen, the thief can spend up to that limit every day until the main key revokes it. Switching to a new daily-key address starts a fresh daily count.' }),
    h('p', { class: 'lead', text: 'Agent keys: up to 8. Each is an ordinary wallet limited to one token, up to 8 allowed recipients, a per-UTC-day limit and an expiry. If one is stolen, the thief can spend up to the limit to the allowed recipients until it expires or the main key revokes it. Limits are per token: setting an agent to another token gives that token its own limit, signed by the main key.' }),
    h('p', { class: 'lead', text: 'Sentinel: an ordinary wallet that can only freeze. Freezing stops every outgoing transfer (main key, daily key and agents) but not recovery or guardian proposals, approvals or finalizing. Only the main key unfreezes (after a finished recovery the new main key can sign Unfreeze). If a sentinel is stolen, the thief can freeze but never move funds, and can freeze again after every Unfreeze until it is replaced: when the sentinel itself is suspect, replace or disable it (SetSentinel) before Unfreeze. The main key can do that while frozen. Freezing does not help against a stolen main key (it can sign Unfreeze); it is for a stolen daily-key or agent wallet.' }),
    h('p', { class: 'lead', text: 'A new main key keeps the roles: finalizeRecovery and RotateMain do not change the daily key, agents, sentinel or frozen; the new main key should review them first (vault bar and Settings).' }),
    h('p', { class: 'lead', text: 'The app is stricter than the contract in a few places: an agent expiry must be at least 5 minutes ahead, it refuses spends near expiry, and it refuses tokens whose decimals it cannot read.' }),
    h('p', { class: 'lead', text: 'Residual risk: a stolen daily key or agent key can still spend up to its limit before you revoke it, so keep limits small. A stolen sentinel can only freeze, but it can freeze again after every Unfreeze until the main key replaces or disables it (SetSentinel).' }));
  const sec = stepBox('SAFETY', 'Before you use it (stage 1 vault; for V2 see V2 in plain words and the stage 3 roles above)',
    'Each leaf signs once; never sign from two copies of one key kit. Every signature saves a newer kit file: always open the kit file with the highest leaf number and keep older ones only as backups. '
    + 'The app never signs at or below the highest leaf the vault has used, but a newest revealed leaf whose transaction never landed, with nothing landed after it, cannot be seen on-chain: only the newest kit knows it. '
    + 'A vault address is valid only on the network it was made on (the chain ID is part of the address); never use a kit on another network. '
    + 'A signed action that never landed stays executable by anyone until the vault nonce moves; to cancel it, perform any other action. '
    + 'When rotating or migrating, keep every new kit until the vault shows its key. '
    + 'Keep the newest key kit and its password backed up in more than one place: a stage-1 vault has no recovery. Rotate before the leaves run out.');
  root.append(dep.box, gas.box, v2.box, roles.box, sec.box);
}
