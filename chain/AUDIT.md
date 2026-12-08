# Audit scope: Vex

This file is the starting point for an independent security review of the Vex contracts. It says what is in
scope, how to build and test, what the contracts promise, and where we would look first. The contracts have no
owner, proxy, pause or upgrade path, so a bug found after a mainnet deploy cannot be fixed in place.

## Commit

Review the commit this file is in (branch `pre-audit-fixes`). Source changes after the internal review are in
`dcee9f7` (contracts, verifier, deploy check) and `9839ab6` (app; VexV2 comment only). `c874c91` regenerates test
vectors, gas reports and the rendered proof. The mainnet deploy must be built from the audited commit.

## In scope

| File | Lines | What it is |
|---|---|---|
| `src/Vex.sol` | 219 | Stage-1 vault: WOTS+ one-time signatures, 1024 leaves per key, nonce, rotate, migrate |
| `src/VexFactory.sol` | 47 | CREATE2 factory for `Vex` |
| `src/VexV2.sol` | 717 | V2 vault: ML-DSA-65 main key, WOTS+ recovery key, 2-of-3 guardians, 48 h delay, daily key, agents, sentinel |
| `src/VexFactoryV2.sol` | 69 | CREATE2 factory for `VexV2` |
| `src/verifiers/WotsMerkleVerifier.sol` | 120 | WOTS+ (w = 16, 67 chains) + height-10 Merkle path verifier |
| `src/verifiers/MlDsa65Verifier.sol` | 76 | Wrapper around the vendored ML-DSA code: key registration, `verify`, `verifyWithContext` |
| `src/interfaces/*.sol` | 41 | `IPQVerifier`, `IMlDsa65Verifier` |
| `src/vendor/mldsa/*` | 2270 | Vendored ML-DSA (FIPS 204) verifier, skalenetwork/mldsa-solidity v1.0.0 (`088fee22`), see `src/vendor/mldsa/VERSION` |

The vendored ML-DSA code is in scope: the vault's main key is only as strong as it. Please confirm it is byte-for-byte
the upstream tag and review it against FIPS 204 (verification, `HintBitUnpack`, `w1Encode`, the context form of M').

Also useful, but secondary:
- `scripts/check-deployment.mjs`: checks a live deploy against the build (runtime code, immutables, code hashes,
  CREATE2 prediction).
- `script/Deploy.s.sol`: the deploy script.
- `app/lib/` (`wots.js`, `signer.js`, `mldsa.js`, `abi.js`, `create2*.js`, `vault*.js`): the client that derives keys,
  picks leaves and signs. Leaf safety depends on it as much as on the contract.

Out of scope: the landing page and the app's UI code (`app/ui/`), the e2e scripts, `test/`.

## Build and test

Requirements: Foundry (solc 0.8.37 is pinned in `foundry.toml`), Node 20+. `lib/` is gitignored; install forge-std
at the commit noted in `foundry.toml`.

```sh
cd chain
forge build
forge test                      # 228 tests: unit, fuzz, invariant, gas, test vectors
node --test app/test/           # 164 client tests (from the repo root: node --test chain/app/test/)
# end to end against a local chain:
anvil --hardfork prague --gas-limit 60000000 &
DEPLOYER_KEY=<anvil account 0 key> forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
node app/e2e/flow.mjs && node app/e2e/flow-v2.mjs && node app/e2e/flow-v3.mjs
node scripts/check-deployment.mjs http://127.0.0.1:8545    # from the repo root
```

Compiler settings: evm `prague`, optimizer 1,000,000 runs, no via_ir, except `src/vendor/mldsa/**` and
`src/verifiers/MlDsa65Verifier.sol`, which build with via_ir and 200 runs, as upstream does.

## How it works, in short

The full rules are in the NatSpec headers of `Vex.sol` and `VexV2.sol`; they are written to be the spec.

**Vex (stage 1).**
- Every action is one WOTS+ signature over
  `keccak256(abi.encode(keccak256("VEX_ACTION_V1"), chainid, vault, nonce, kind, keccak256(params)))`
  and uses one leaf.
- Kinds: TransferETH, TransferERC20, RotateKey, Migrate.
- Leaf 1023 can only rotate.
- Every key ever installed is recorded, so it can never be installed again.
- A valid signature on an unused leaf always burns the leaf and the nonce. Transfers run in a self-call with a fixed
  `ACTION_GAS`; a failure there emits `ActionFailed` instead of reverting.

**VexV2.**
- The main key is ML-DSA-65, signing with the context `"VEX_V2"`. It is stateless, so replay protection is the
  nonce alone.
- The public key is given in calldata and must hash to `mainKeyHash`. It must be registered in the verifier first
  (about 13.9M gas, one transaction).
- Recovery:
  - The recovery key (WOTS+, one leaf per proposal) or 2 of 3 guardians propose a new main key.
  - The proposal becomes final 48 hours later, unless the main key cancels.
  - Main keys can never come back (`usedMainKey`).
- Limited roles, all ordinary ECDSA addresses:
  - daily key: per-token limits per UTC day;
  - up to 8 agents: one token each, allowed recipients, a limit and an expiry;
  - sentinel: can only freeze spending.

## Properties we rely on

Please try to break these.

1. **No forgery.** No signer other than the current main key (V2) or current WOTS key (stage 1) can move funds or
   change settings. The guardians and the recovery key can only do so through a proposal, and only after the delay.
2. **No leaf reuse.** No WOTS leaf can be made to sign two different digests through the contract. The cases are:
   - a revert after the signature is public;
   - a rotate back to an old key;
   - a recovery key epoch change;
   - a relayer that sends too little gas.
3. **No replay.** No signature is valid twice:
   - not across nonces;
   - not across vaults or chains;
   - not across the two vault types;
   - not across the stage-1 and recovery digests;
   - not under an empty or foreign ML-DSA context.
4. **No griefing by the submitter.** A relayer cannot make a signed action fail (and burn its leaf) on purpose:
   - not by choosing the gas;
   - not by front-running;
   - not by the order of transactions.
5. **Recovery.**
   - At most one proposal at a time.
   - The main key can always cancel before `eta`.
   - A proposal can never install the current or an earlier main key, or an unregistered key.
   - Guardian approvals from an older `guardianEpoch` never count.
6. **Limits.** A daily key or agent can never spend more than its limit within one UTC day. An agent can never pay
   anyone off its list or spend after its expiry. Nothing can spend while frozen.
7. **Addresses.** `create` deploys exactly at `predict`. The address commits to every constructor argument, including
   the chain id. A vault cannot be pre-deployed by someone else with other parameters at the address the app shows.
8. **No stuck vault.** A frozen vault whose main key is lost can still recover and unfreeze. A stage-1 key can never
   run out without a successor.

## Known limits and accepted risks

These are by design; they are stated in the contract headers and in the app.

- **2× around midnight UTC.** Daily-key and agent limits are per UTC calendar day, so up to twice a limit can be spent
  within minutes around midnight UTC.
- **The ECDSA roles are not post-quantum.** Guardians, daily key, agents and sentinel are ordinary keys. With guardians
  enabled, the vault is only as strong as the weaker of the recovery key and the guardian pair once the main key is
  lost.
- **Key reuse across vaults.** The contract cannot see a WOTS key reused in two vaults or on two chains. The client
  makes a fresh seed for every vault, every rotation and every recovery key.
- **Signed but unsent actions.** A V2 action that was signed but never sent stays valid until its nonce is used.
- **Large stage-1 actions can fail.** A transfer to a contract that needs more than `ACTION_GAS` (2M), or a Migrate of
  very many tokens, fails with `ActionFailed` and spends its leaf.
- **ML-DSA cost.** ML-DSA registration costs about 13.9M gas, and an action about 3.7–3.8M. This is close to the
  16,777,216 per-transaction cap of EIP-7825.
- **Token behaviour.** ERC-20 calls tolerate tokens without a return value. Fee-on-transfer and rebasing tokens are
  not accounted for specially.

## Where we would look first

- **Stage-1 self-call.** `Vex.execute` → `runAction`: the up-front `InsufficientGas` check against the 63/64 rule; the
  ordering of the leaf burn and the nonce versus the external calls; and reentrancy through `runAction`, which is
  self-only.
- **`VexV2.proposeRecovery`.** The leaf is burned before the proposal checks; then the `RecoveryRejected` path; and the
  interplay with `guardianEpoch` and `recoveryEpoch`.
- **`MlDsa65Verifier`.**
  - Context handling: over 255 bytes, empty, and the explicit `""`.
  - The length checks before the vendored code runs.
  - What `register` stores and whether a registration can be front-run or shadowed.
- **Storage layout of `VexV2`.** `usedMainKey` was appended last on purpose, so `digest` vectors stay stable. A V2
  vault has no proxy, so this is not about upgrades: please just check nothing else moved.
- **Daily key and agent accounting.**
  - The day index.
  - Re-setting a role on the same day.
  - Switching an agent's token and back.
  - Revoke followed by re-add.
- **Client.** `app/lib/signer.js`: leaf selection (`nextLeaf`, `findRetryLeaf`, `checkSignable`), and that a leaf is
  marked used in the saved kit before its signature leaves the page.

## Internal review (2026-12-08, not an independent audit)

An AI-assisted review in four parts (VexV2 and its factory; stage 1, WOTS+ and the leaf logic; the vendored ML-DSA
code; the browser client), with proof-of-concept tests for each finding. It does not replace an independent audit.

- **Contracts: no critical, high or medium finding.** The vendored ML-DSA sources are the upstream blobs at
  `088fee22` (one documented import path differs). Differential tests against noble 0.7.1 (60 cases), z exactly at
  the bound, duplicate and out-of-order hints and factory shadowing were all handled as FIPS 204 requires.
- **High, client (fixed):** with leaves 0..1021 used and a leaf-1022 action still pending, the client signed a rotate
  with leaf 1023 at the same nonce. If the pending action landed first, the rotate could never verify and the key,
  and so the vault, was dead. `signer.js` `checkSignable` now refuses the last leaf while another signature of the
  kit has not landed (test in `app/test/signer.test.mjs`).
- **Medium, client (fixed):** the nonce a signature is made for comes from the configured public RPC, and the signed
  calldata was simulated through that same RPC. A lying RPC could hand out a future nonce and keep the signature to
  replay later. Signed calldata is now simulated only through the wallet's own node (`ui/core.js` `simulateSigned`),
  which rejects a future-nonce signature, and the configured RPC never sees it.
- **Medium, client (fixed):** token decimals came from the configured RPC alone, so it could inflate a signed amount.
  ERC-20 withdrawals now re-read `decimals()` through the wallet's node and refuse on a mismatch, and the confirm
  step shows base units. Daily-key and agent limits still read decimals from the configured RPC only.
- **Low, accepted (the contracts cannot change):** a stolen sentinel can freeze again after every Unfreeze until the
  main key replaces it (documented in the app); a stage-1 Migrate can be made to fail, burning a leaf, by donating
  1 wei of a listed token that caps transfers; a signature that never landed stays valid at its nonce (stage 1 and
  V2); TransferETH, TransferERC20 and Migrate do not refuse a zero address on-chain (the client does).
- **Low, open (client):** the kit KDF is PBKDF2-SHA256 with 600k iterations, not memory-hard, and the only password
  rule is 12 characters; the app sets no `frame-ancestors` (it must come from the host as an HTTP header).

## Deployments

- **Mainnets, deployed unaudited on the owner's decision (2026-12-08).** Robinhood Chain (4663), Ethereum (1), Base (8453),
  Arbitrum One (42161), Optimism (10), BNB Chain (56) and Polygon (137), built from `79de203` (Ethereum from `9012ff5`; contract sources
  unchanged since `a9c8613`), one deployer at nonce 0 on each, so every network has the same four addresses
  (`deployments/<id>.json`). `scripts/check-deployment.mjs` and `scripts/live-proof.mjs` pass against each.
  An audit would cover these deployed bytecodes as they are;
  fixes would need a new deployment.
- **Robinhood Chain Testnet (46630).** Built from `a9c8613` (`deployments/46630.json`). `scripts/check-deployment.mjs`
  passes against it, and the three e2e flows pass on an anvil fork of it. The older deploy from `430b1e7` predates
  these fixes and is superseded (`deployments/superseded/`).
- **Local reference.** `deployments/31337.json` (anvil, deterministic addresses) is built from `9839ab6`.
  `scripts/check-deployment.mjs` passes against it.
