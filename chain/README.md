# Vex

Experimental · not audited · testnet only.

A vault for EVM testnets whose spending key uses hash-based one-time signatures (WOTS+ in a Merkle tree), designed to resist quantum attacks on ECDSA. It holds ETH and ERC-20 tokens and releases them only against such a signature (w=16, height 10, keccak256 throughout, 1024 one-time leaves). There is no admin, owner, proxy or upgrade function, and a vault's verifier is fixed when it is created. Keys are generated in the browser. No server, no analytics; the seed and kit password stay in the browser. Experimental, not audited, and not a claim of quantum safety.

Stage 2 adds a second vault, **V2**, whose main key is **ML-DSA-65** (FIPS 204), with a hash-based recovery key and two-of-three guardians as ways back in (see "V2 in plain words" below). Stage 3 adds three optional limited roles to V2 (a daily key, agent keys and a sentinel; see "Stage 3 roles in plain words" below). Stage 1 is unchanged.

Target networks: Robinhood Chain Testnet (46630) and Base Sepolia (84532).

## Layout

- `src/`: `Vex`, `VexFactory`, the `IPQVerifier` interface and `WotsMerkleVerifier`; for stage 2, `MlDsa65Verifier` (ML-DSA-65 with a key registry, `IMlDsa65Verifier`) over the vendored ML-DSA library in `src/vendor/mldsa/` (MIT, upstream and commit in its `VERSION`; built with via_ir, optimizer_runs 200).
- `test/`: Foundry tests (unit, fuzz, invariant, cross-implementation vectors) and `Gas.t.sol`, which writes `gas/actions/*.txt` (one cold-state test per action; stage 1 as `execute_*`/`factory_create`, stage 2 as `v2_*`, measured on the canonical default-profile `VexV2` and `VexFactoryV2` artifacts).
- `app/`: the static web app (no build step, no server, no analytics). Tests in `app/test/`, end-to-end flow in `app/e2e/flow.mjs`.
- `script/`: `Deploy.s.sol` and the owner's deploy steps in `script/README.md`.
- `deployments/<chainId>.json`: addresses and code hashes written by the deploy script.
- `gas/`: committed gas output (`actions/*.txt`, `vault.txt`, `verifier.txt`); `vault.txt` and `verifier.txt` are regenerated with `sh scripts/gas-reports.sh` (stdout only, no colour, checked for leaked paths).
- `scripts/`: `make-vectors.mjs` (test vectors), `make-mldsa-vectors.mjs` (ML-DSA-65 vectors: NIST ACVP subset and empty-context digest vectors) and `render-proof.mjs` (see Proof below; it also renders `app/lib/create2-params.js`, the pinned `Vex` creation code, from `test/vectors/create2.json`).

## Run the tests

Contracts (Foundry; binaries are in `~/.foundry/bin`):

```
cd chain
forge test
```

App libraries:

```
node --test chain/app/test/
```

End-to-end flows against a local anvil (use the app's own libraries, no browser):

```
anvil &
DEPLOYER_KEY=<anvil account 0 key> forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
node chain/app/e2e/flow.mjs      # stage 1
node chain/app/e2e/flow-v2.mjs   # stage 2 (V2)
node chain/app/e2e/flow-v3.mjs   # stage 3 (roles)
node chain/scripts/check-deployment.mjs http://127.0.0.1:8545   # on-chain code equals the built artifacts
```

Pass the key through the environment only; never write it to a file.

## Serve the app

```
node chain/app/serve.mjs
```

Then open the printed local address. The page sets a strict content security policy: scripts are local files only, and requests may go only to the configured testnet RPCs (Robinhood Chain Testnet, Base Sepolia, local anvil), the read-only mainnet RPCs and mempool.space used by the Scan tab, which only reads whether an address has exposed its public key.

## V2 in plain words

Experimental · not audited · testnet only.

- **Main key: ML-DSA-65** (FIPS 204, the NIST post-quantum signature standard). It is designed to resist quantum attacks, which is not a guarantee. A signature is 3,309 bytes and a public key 1,952 bytes, so V2 actions cost far more gas than stage 1 (see Gas below). Before a vault can use a main key, the key is registered once in the on-chain ML-DSA verifier; that costs about 13.9M gas, once per key.
- **Recovery key: hash-based** (the same WOTS+ Merkle signature as stage 1, 1,024 one-time leaves). Keep it **offline**. Each proposal uses **one leaf**, and a leaf is never reused. Every signature makes a newer recovery kit file: **always open the newest recovery kit file, and keep only that one** (back it up, and after each signature replace every backup copy with the new file). The real risk of an older copy: if a proposal was signed but reverted or was dropped, its signature may be public while the chain does not record the leaf as used; an older copy does not know the leaf was revealed and could sign a different proposal with it, and two signatures from one leaf can let an attacker forge a recovery proposal.
- **The recovery kit is as powerful as the main kit.** Anyone with the recovery kit and its password can propose a new main key and take over the vault 48 hours later, unless the main key cancels in time. Store it offline and as carefully as the main kit.
- **Recovery helps with a lost main key, not a stolen one.** It also helps if the main key leaked but nobody has used it yet. Whoever holds a stolen main key can empty the vault at once and cancel any recovery.
- **Guardians are ordinary wallets** (normal ECDSA addresses). They are not post-quantum. Two of the three must approve a recovery.
- **Every key change by recovery or guardians waits 48 hours**, and the main key can **cancel** it during that time.
- **What cancels a pending recovery:** replacing the recovery key, replacing the guardians, or rotating the main key. **Migrate does not** cancel it (the app blocks Migrate while a recovery is pending).
- **A signed action that never landed stays valid** until another action uses that nonce. Anyone who has the signature can still submit it.
- **If the main key is lost,** the vault is only as safe as the weaker of the recovery key and the guardian pair: whoever controls either one can start a recovery, and after 48 hours without a cancel, take over.
- **Never re-install an old main key.** Finalizing a recovery changes the main key but not the vault nonce. If a vault ever went back to an older main key, any action that key signed for the current nonce and never sent would become valid again.
- **The vendored ML-DSA verifier is unaudited third-party code** (see Vendored code below). So is this project.
- There is no admin, owner, proxy or upgrade function; the verifiers are fixed when a vault is created.
- Stage 3 roles (daily key, agents, sentinel) are ordinary wallets with capped power; see "Stage 3 roles in plain words" below.

## Stage 3 roles in plain words

Experimental · not audited · testnet only. These roles exist only in `VexV2` (made by `VexFactoryV2`). The daily key, the agent keys and the sentinel are **ordinary wallets (normal ECDSA addresses), not post-quantum**. Their power is capped by limits the main key sets, and the main key can revoke or replace each of them. Limits are counted per token and per UTC day; there is no price oracle, so a limit is an amount of that token (ETH or an ERC-20), never a dollar value.

- **Daily key (optional, off by default).** An ordinary wallet that may spend, by itself, up to a per-token limit each UTC day. If it is stolen, the thief can spend up to that limit every day until the main key revokes it. Switching to a new daily-key address starts a fresh daily count for the new address.
- **Agent keys (up to 8).** Each is an ordinary wallet limited to one token, up to 8 allowed recipients, a per-UTC-day limit and an expiry time. If one is stolen, the thief can spend up to its limit per day, only to those recipients, until it expires or the main key revokes it. Limits are per token: setting an agent to another token gives it that token's own limit and count, and that change is signed by the main key.
- **Sentinel.** An ordinary wallet that can only freeze. Freezing stops every outgoing transfer: main-key transfers, Migrate, the daily key and the agents. It does not stop recovery or guardian proposals, approvals or finalizing a recovery, nor settings changes by the main key. Only the main key unfreezes (after a finished recovery the new main key can sign Unfreeze). If a sentinel is stolen, the thief can freeze the vault but can never move funds; it can also freeze again after every Unfreeze until it is replaced. The main key can replace or disable the sentinel even while frozen: when the sentinel itself is suspect, replace or disable it (SetSentinel) before Unfreeze. Freezing does not help against a stolen main key, which can sign Unfreeze; it is for a stolen daily-key or agent wallet.
- **A new main key keeps the roles.** `finalizeRecovery` and `RotateMain` do not change the daily key, agents, sentinel or `frozen`; the new main key should review them first (the app shows the roles in the vault bar and in Settings).
- **The app is stricter than the contract** in a few places: it asks for an agent expiry at least 5 minutes ahead, it refuses to spend near an agent's expiry, and it refuses tokens whose decimals it cannot read.
- Residual risk: a stolen daily key or agent key can still spend up to its limit before you notice and revoke it, so keep limits small. A stolen sentinel can freeze the vault, and freeze it again after every Unfreeze until it is replaced: replace or disable the sentinel (SetSentinel) before Unfreeze when the sentinel itself is suspect.

## Proof

The block below is generated from `deployments/*.json` and `gas/*.txt`. After a testnet deploy writes `deployments/<chainId>.json`, run `node chain/scripts/render-proof.mjs` to refresh it (also the root `README.md` and the app's Docs tab). `node --test chain/app/test/` fails if it is out of date.

<!-- proof:start -->
**Experimental · not audited · testnet only.** Generated by `chain/scripts/render-proof.mjs` from `deployments/*.json` and `gas/*.txt`. Do not edit between the markers.

#### Deployments

**Robinhood Chain Testnet** (chain ID 46630)

| Contract | Address | Code hash (keccak256 of runtime code) |
|---|---|---|
| VexFactory | `0x7aEA07A77D7Fe9a4fd9241BaA3dbcA7E0b80dd72` | `0xdc4f66bd709fdd81088a718ef7648e0d6419a24fb1e6cbe5dbdee7027271c8cb` |
| WotsMerkleVerifier | `0x11E891C95cB0D6190327A784f7E8c52C03f80f3A` | `0x1e60548adca25c1ec58107906677743201ac89c27ce0d693d1f71213ac950809` |
| VexFactoryV2 | `0x4C48cf19243e6534ad59a36f61b542175aFC4dC6` | `0xf219aae599213dbb1b1341eef2c39c0e42be151a679bb8d2aec77d6f93952ba8` |
| MlDsa65Verifier | `0x95B65ebEF184CC38CF24Ee04975dA658305aA659` | `0x51475e6b5ef7f23fa581b82a854538e5a0750871bf16ac97d5586217c48b66ce` |

Built from commit `430b1e7`.

**Base Sepolia** (chain ID 84532)

Not deployed yet. Addresses and code hashes will appear here from `deployments/84532.json` after the owner deploys (steps in `script/README.md`).

**Local reference deployment (anvil, deterministic)** (chain ID 31337)

| Contract | Address | Code hash (keccak256 of runtime code) |
|---|---|---|
| VexFactory | `0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512` | `0xc3e65c9a22d68effdc615470a4bea633e7206d608b068786be71661d8f558342` |
| WotsMerkleVerifier | `0x5FbDB2315678afecb367f032d93F642f64180aa3` | `0x1e60548adca25c1ec58107906677743201ac89c27ce0d693d1f71213ac950809` |
| VexFactoryV2 | `0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9` | `0x89becd8f627c2bf1ba2825805f699b280b1904ecc28a5ff0765126c589c54bae` |
| MlDsa65Verifier | `0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0` | `0x176183657262697e4629c6c72a816f214ff3117ab35f043129e39dc597f2caf7` |

Built from commit `3e84736`. Anvil deploys from the default dev account are deterministic, so these addresses repeat on every fresh anvil.

#### Gas

**Stage 1 (hash-based key only)**

| Action | Execution gas | Approx. full transaction gas |
|---|---|---|
| Factory `create` (new vault) | 647,468 | 669,556 |
| `execute` TransferETH | 189,811 | 251,371 |
| `execute` TransferERC20 | 186,730 | 248,586 |
| `execute` RotateKey | 192,362 | 254,606 |
| `execute` Migrate (ETH + 1 token) | 197,364 | 259,576 |
| Verifier `verify` alone (median, `gas/verifier.txt`) | 118,421 | n/a |

**Stage 2 (V2: ML-DSA-65 main key)**

| Action | Execution gas | Approx. full transaction gas |
|---|---|---|
| ML-DSA `register` (once per main key) | 13,867,640 | 13,920,144 |
| `VexFactoryV2` `create` (new vault) | 3,554,655 | 3,577,711 |
| `execute` TransferETH | 3,740,862 | 3,847,054 |
| `execute` TransferERC20 | 3,737,843 | 3,844,139 |
| `execute` RotateMain | 3,743,971 | 3,850,407 |
| `execute` Migrate (ETH + 2 tokens) | 3,811,637 | 3,918,213 |
| `execute` SetRecovery | 3,789,357 | 3,896,365 |
| `execute` SetGuardians | 3,743,593 | 3,849,877 |
| `execute` CancelRecovery (one pending) | 3,738,797 | 3,844,649 |
| `proposeRecovery` (recovery key) | 212,568 | 273,904 |
| `approveRecovery` (first guardian) | 46,380 | 67,956 |
| `approveRecovery` (second guardian, starts the wait) | 73,351 | 94,927 |
| `finalizeRecovery` (after 48 h) | 52,378 | 73,442 |

**Stage 3 (roles)**

| Action | Execution gas | Approx. full transaction gas |
|---|---|---|
| `execute` SetDailyKey (replace a key, 8 tokens) | 3,990,233 | 4,099,661 |
| `execute` SetAgent (replace an agent, 8 recipients) | 3,743,398 | 3,851,378 |
| `execute` RevokeAgent | 3,724,553 | 3,830,533 |
| `execute` SetSentinel | 3,727,956 | 3,833,900 |
| `execute` Unfreeze | 3,694,595 | 3,800,495 |
| `freeze` (sentinel) | 9,152 | 30,216 |
| `dailySpend` ETH (daily key) | 69,119 | 90,675 |
| `dailySpend` ERC-20 (daily key) | 67,666 | 89,246 |
| `agentSpend` ERC-20 (agent) | 72,330 | 93,910 |

Each action is measured in its own test (`test/Gas.t.sol`, output `gas/actions/*.txt`) as a nested call inside one transaction, so every figure starts from cold state on a local EVM (setup state is committed first, and a test checks that earlier calls do not warm later ones). The stage-2 and stage-3 figures are measured on the canonical default-profile build of `VexV2` and `VexFactoryV2` (the same artifacts the deploy script ships). **Execution gas** is the gas the nested call used: it excludes the 21,000 base transaction cost and the calldata cost (a V2 `execute` carries a 1,952-byte key and a 3,309-byte signature). **Approx. full transaction gas** is 21,000 plus the larger of (calldata gas + execution gas) and the EIP-7623 calldata floor, with calldata gas 4 per zero byte and 16 per non-zero byte of the actual call data; it ignores access lists and refunds, and it counts the 2,600 cold-account charge for the contract called, which a real transaction does not pay. Every transaction above must (and in the tests does) fit the per-transaction gas cap of 16,777,216 (EIP-7825). Registering a main key in the ML-DSA verifier costs about 13.9M gas, once per key, in its own transaction. Contract deployment cost and size for stage 1 come from `forge test --gas-report` (`gas/vault.txt`, `gas/verifier.txt`):

| Contract | Deployment gas | Size (bytes) |
|---|---|---|
| Vex | 1,109,795 | 4,917 |
| VexFactory | 1,336,425 | 6,134 |
| WotsMerkleVerifier | 320,345 | 1,266 |

Real testnet costs can differ (for example L2 data fees).

#### Vendored code

The ML-DSA-65 verifier library in `src/vendor/mldsa/` is **unaudited third-party code**: [https://github.com/skalenetwork/mldsa-solidity](https://github.com/skalenetwork/mldsa-solidity) at commit `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` (tag v1.0.0), licence MIT. This project wraps it in `MlDsa65Verifier` and has not audited it. The app signs with @noble/post-quantum 0.7.1 (MIT), @noble/curves 2.4.0 (MIT), @noble/hashes 2.4.0 (MIT), vendored under `app/vendor/`.
<!-- proof:end -->

## Security notes (stage 1)

These notes are for the stage-1 vault (one hash-based key). For a V2 vault (main key, recovery key, guardians) read "V2 in plain words" above; where they differ, that section applies.

- Each leaf signs once. Signing twice with one leaf can leak the key, so the app tracks used leaves and the contract refuses a spent leaf. Never sign from two copies of the same key kit at once.
- (Stage 1) The key kit (the `vex-kit-….txt` file the app saves, a sealed VX1 text, plus its password) is the only way to spend. Keep encrypted backups of the newest kit file in more than one place. Lose it and the funds are stuck: a stage-1 vault has no recovery. (A V2 vault has a recovery key; there, keep only the newest recovery kit file, backed up, and replace every backup after each signature.)
- Every signature saves a newer kit file (its name ends in `-leaf<N>.txt`). Always open the kit file with the highest leaf number; keep older ones only as backups. The app reads the vault's used-leaf bitmap and never signs at or below the highest leaf the vault has used, and warns when an opened kit is older than that. Residual risk: if the newest kit revealed a leaf whose transaction never landed, and nothing landed after it, the chain cannot show that leaf; only that newest kit records it, so an older kit could sign it again.
- A signed action that never landed stays executable by anyone until the vault nonce moves; to cancel it, perform any other action.
- A vault address is valid only on the chain it was created for: the factory's CREATE2 salt is `keccak256(abi.encode(block.chainid, pubSeed, root))`, so the same key gives a different address on every chain even where the factory address is the same. Never use a kit on another network. The app computes the vault address itself (CREATE2 with the factory and verifier from `app/config.js` and the pinned `Vex` creation code) and refuses to continue if the RPC's `factory.predict` returns something else.
- When rotating or migrating, keep every new kit until the vault shows its key.
- Rotate to a fresh key before the leaves run out (the last leaf can only rotate).
- Experimental and not audited. Use throwaway testnet funds only.
