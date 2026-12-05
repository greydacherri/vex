// Shared pieces of the V2 screens: session shape, vault reads, kit seal/save steps, key registration and the
// main-key action pipeline (runActionV2). Same ordering rules as the stage-1 pipeline in core.js.
import { sealKit, openKit } from '../lib/kit.js';
import { keyId, simulate, hasCode, call, getBalance } from '../lib/vault.js';
import {
  readVaultV2, prepareActionV2, prepareRegistration, isRegistered, blockTimestamp, mainKeyFromKit, RecoveryPendingError,
  REGISTER_GAS_FLOOR, TX_GAS_CAP,
} from '../lib/vault-v2.js';
import { detectVaultVersion, v2KitFilename, recoveryStatus, chainNow, shortHash } from '../lib/v2view.js';
import { readFrozen, readRoleSummary, NotV2VaultError } from '../lib/roles-v2.js';
import {
  state, h, chain, rpcUrl, cs, errText, stepBox, waitClick, saveKitStep, passwordPair, ensureAccount, sendAndWait,
  signingLock, explorerLink,
} from './core.js';

export const LABEL = 'experimental · not audited · testnet only';
export const ECDSA_NOTE = 'Guardians are ordinary wallets (ECDSA keys), not post-quantum. Any 2 of the 3 can propose a new main key; '
  + 'it takes effect only 48 hours later, and your main key can cancel it during that time. Choose people or devices you trust, '
  + 'and keep using your main key at least every few days so you would notice a proposal.';
export const CLEARS_PENDING = 'This also cancels any pending recovery proposal and clears guardian approvals.';
export const RECOVERY_SAVE_WARNING = 'Always open the newest recovery kit file and keep only that one. An older copy does not know about a leaf whose proposal reverted or was dropped; '
  + 'signing again with that leaf, whose signature may already be public, can let an attacker forge a recovery proposal.';

export const netV2 = () => ({ ...chain(), chainId: state.chainId });
export const v2Ready = () => !!(chain().factoryV2 && chain().mlDsaVerifier && chain().verifier);
export const isV2 = (s = state.session) => !!s && s.v === 2;

/** 0 (no code), 1 (stage-1) or 2 (V2) for the vault at `addr` on the selected network. */
export const vaultVersion = (addr) => detectVaultVersion(addr, {
  hasCode: (a) => hasCode(rpcUrl(), a),
  call: (a, d) => call(rpcUrl(), a, d),
});

/** A V2 session: the opened main kit and its ML-DSA key pair. `retired` is a reason string when it cannot sign. */
export function v2Session(kit, password, sealed, retired = null) {
  return { v: 2, kit, main: mainKeyFromKit(kit), password, sealed, retired, info: null };
}

/**
 * readVaultV2 + balance + the block's timestamp (for the recovery countdown) + frozen and roles (readRoleSummary)
 * (both null for a V2 build without the roles; the frozen banner and the roles notice then stay hidden).
 */
export async function readV2Info(vault) {
  const url = rpcUrl();
  const [st, balance] = await Promise.all([readVaultV2(url, vault), getBalance(url, vault)]);
  const noRoles = (e) => { if (e instanceof NotV2VaultError) return null; throw e; };
  const [ts, frozen, roles] = await Promise.all([
    blockTimestamp(url, st.block),
    readFrozen(url, vault, st.block).catch(noRoles),
    readRoleSummary(url, vault, st.block).catch(noRoles),
  ]);
  return { ...st, balance, frozen, roles, blockTs: Number(ts), readAt: Date.now() };
}

export const pendingStatus = (info) => (info ? recoveryStatus(info.pending, chainNow(info.blockTs, info.readAt)) : { pending: false });

export const mainKitName = (kit, hash, tag) => v2KitFilename(kit, hash, tag);
export const recKitName = (kit, key, tag) => v2KitFilename(kit, keyId(key.pubSeed, key.root), tag);

/** Password pair + "Seal" button; seals `kit` and opens it again before anything depends on it. */
export async function sealStep(parent, kit, { no = 'SEAL', title, lead, label }) {
  const s = stepBox(no, title, lead);
  const pw = passwordPair(label);
  const seal = h('button', { class: 'pill', type: 'button', text: title });
  s.body.append(pw.el, h('div', { class: 'btns' }, seal));
  s.box.classList.add('hot');
  parent.append(s.box);
  for (;;) {
    await waitClick(seal);
    try {
      const password = pw.get();
      seal.disabled = true;
      s.status('info', 'Sealing…');
      const text = await sealKit(kit, password);
      const back = await openKit(text, password);
      if (JSON.stringify(back) !== JSON.stringify(kit)) throw new Error('The sealed kit did not open to the same content. Try again.');
      s.status('ok', 'Sealed and checked.');
      s.box.classList.replace('hot', 'done');
      return { password, text };
    } catch (e) { s.status('bad', errText(e)); seal.disabled = false; }
  }
}

/** Save step for a main kit. */
export const saveMainKit = (parent, kit, text, hash, { title, lead, tag = '' }) => saveKitStep(parent, {
  text, filename: mainKitName(kit, hash, tag), title,
  lead: lead || `Your main key (ML-DSA-65, key ${shortHash(hash)}) for daily use. It signs any number of actions. Anyone with this file and its password can spend. Valid only on ${chain().name}.`,
});

/** Save step for a recovery kit, with the "offline, separately" instruction. */
export function saveRecoveryKit(parent, kit, text, key, { title, lead }) {
  parent.append(h('div', { class: 'note warn', text: 'Store the recovery kit offline (for example on a USB stick or printed), separately from the main kit, and just as carefully. '
    + 'Anyone with this file and its password can propose a new main key and take over the vault 48 hours later, unless the main key cancels in time. '
    + 'It helps when the main key is lost (or leaked but not yet used); it cannot save the funds once someone else uses a stolen main key, because that key can empty the vault at once and cancel any recovery.' }));
  return saveKitStep(parent, { text, filename: recKitName(kit, key), title, lead });
}

/** Register an ML-DSA main key in the verifier unless it already is. Resolves once it is registered. */
export async function registerStep(parent, pk, hash) {
  const url = rpcUrl();
  const ml = chain().mlDsaVerifier;
  const s = stepBox('REGISTER', 'Register the main key',
    `One-time per key: the ML-DSA verifier stores the 1952-byte public key so later signatures are cheaper. About 13.9M gas. The gas limit is this network's own estimate plus 10% (at least ${REGISTER_GAS_FLOOR.toLocaleString('en-US')}); if that is above ${TX_GAS_CAP.toLocaleString('en-US')}, nothing is sent. Key ${shortHash(hash)}.`);
  parent.append(s.box);
  if (await isRegistered(url, ml, hash)) {
    s.status('ok', 'This key is already registered. Nothing to send.');
    s.box.classList.add('done');
    return;
  }
  const go = h('button', { class: 'pill', type: 'button', text: 'Register key' });
  s.body.append(h('div', { class: 'btns' }, go));
  s.box.classList.add('hot');
  for (;;) {
    await waitClick(go);
    go.disabled = true;
    try {
      const from = await ensureAccount();
      s.status('info', 'Estimating gas…');
      const tx = await prepareRegistration(url, ml, pk, { from });
      if (tx) {
        s.status('info', 'Simulating…');
        await simulate(url, { from, ...tx });
        await sendAndWait(tx, s);
      }
      if (!(await isRegistered(url, ml, hash))) throw new Error('The key is still not registered. Try again.');
      s.status('ok', 'Key registered.');
      s.box.classList.replace('hot', 'done');
      return;
    } catch (e) { s.status('bad', errText(e)); go.disabled = false; }
  }
}

/** Re-read the vault right before a Migrate broadcast: refuse while a recovery proposal is pending. */
export async function noPendingRecovery(vault) {
  const st = await readVaultV2(rpcUrl(), vault);
  if (st.pending.eta !== 0n) {
    throw new RecoveryPendingError('A recovery proposal is pending on this vault. Not sending. Cancel it first with "Cancel recovery" in the banner, then migrate.');
  }
}

/**
 * confirm -> sign under the signing lock (digest checked against the vault, signature self-verified) -> Send ->
 * session checks -> beforeSend -> simulate -> broadcast. A main kit holds no leaf record, so signing changes no kit
 * file: there is nothing new to save. Resolves with the receipt, or null if cancelled or refused.
 */
export async function runActionV2(parent, { kind, fields, rows, beforeSend }) {
  const sess = state.session;
  const c = chain();
  const conf = stepBox('CONFIRM', 'Check every line', 'Signed with your ML-DSA-65 main key. The signature is valid only for this action at the vault\'s current nonce.');
  conf.box.classList.add('confirm', 'hot');
  conf.body.append(h('dl', {}, [
    ...rows,
    ['Network', `${c.name} (chain ${state.chainId})`],
    ['From vault', cs(sess.kit.vault)],
  ].flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { class: /^0x/.test(v) ? 'mono' : '', text: v })])));
  const go = h('button', { class: 'pill', type: 'button', text: 'Sign' });
  const cancel = h('button', { class: 'pill ghost', type: 'button', text: 'Cancel' });
  conf.body.append(h('div', { class: 'btns' }, go, cancel));
  parent.append(conf.box);
  const choice = await Promise.race([waitClick(go).then(() => true), waitClick(cancel).then(() => false)]);
  go.disabled = true; cancel.disabled = true;
  if (!choice) { conf.status('info', 'Cancelled. Nothing was signed.'); return null; }

  let token; let p;
  try {
    token = signingLock.acquire(sess);
    signingLock.check(token, state.session);
    if (sess.retired) throw new Error(sess.retired);
    conf.status('info', 'Checking the digest with the vault and signing…');
    p = await prepareActionV2({ url: c.rpc, chainId: state.chainId, kit: sess.kit, kind, fields });
    signingLock.check(token, state.session);
  } catch (e) {
    conf.status('bad', errText(e)); return null;
  } finally {
    if (token) signingLock.release(token);
  }
  conf.status('ok', `Signed for nonce ${p.nonce}; the digest matches the vault and the signature verified locally. Your main kit file does not change.`);

  const b = stepBox('SEND', 'Broadcast');
  const send = h('button', { class: 'pill', type: 'button', text: 'Send transaction' });
  b.body.append(h('div', { class: 'btns' }, send));
  b.box.classList.add('hot');
  parent.append(b.box);
  for (;;) {
    await waitClick(send);
    send.disabled = true;
    try {
      if (!parent.isConnected || state.session !== sess) {
        throw new Error('This vault is no longer the open one (closed, reopened or replaced). Not sending.');
      }
      if (sess.retired) throw new Error(`${sess.retired} Not sending.`);
      if (beforeSend) { b.status('info', 'Re-checking the vault…'); await beforeSend(); }
      const from = await ensureAccount();
      const tx = { to: sess.kit.vault, data: p.calldata };
      b.status('info', 'Simulating…');
      await simulate(c.rpc, { from, ...tx });
      const { hash, receipt } = await sendAndWait(tx, b);
      b.status('ok', `Confirmed in block ${Number(receipt.blockNumber)}.`);
      b.body.append(h('p', {}, 'Transaction: ', explorerLink('tx', hash)));
      b.box.classList.remove('hot');
      return receipt;
    } catch (e) {
      b.status('bad', `${errText(e)} If another action landed meanwhile, this signature is stale: start again.`);
      send.disabled = false;
      send.textContent = 'Try sending again';
    }
  }
}
