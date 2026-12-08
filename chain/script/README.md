# Testnet deploy (owner steps)

1. Create a fresh wallet that is not linked to any other identity or funds.
2. Fund it from the faucets:
   - Robinhood Chain testnet: https://faucet.testnet.chain.robinhood.com
   - Base Sepolia: use any Base Sepolia faucet.
3. `cd chain && cp .env.example .env`, then put the key in `.env` as `DEPLOYER_KEY` (the 0x-prefixed hex key)
   (`chain/.env` is gitignored).
4. `forge clean && forge build` (a clean build: the script deploys from the build artifacts in `out/`,
   and stale artifacts from an older build would put old bytecode on chain), then
   `set -a && source .env && set +a && export DEPLOY_COMMIT=$(git rev-parse --short HEAD)`
5. Deploy (writes `deployments/<chainId>.json`):
   - `forge script script/Deploy.s.sol --rpc-url $RPC_46630 --broadcast`
   - `forge script script/Deploy.s.sol --rpc-url $RPC_84532 --broadcast`
6. Check what is on chain against what this repo builds (same clean build as step 4): `node chain/scripts/check-deployment.mjs <rpc>` (from the repo root, with the same RPC URL as the deploy). It compares the runtime code of every deployed contract with the canonical build artifacts, checks the code hashes in `deployments/<chainId>.json`, and exits 1 on any mismatch. Do not commit if it fails.
7. Commit only `deployments/*.json`.

One run deploys four contracts, in this order (stage-1 contracts first, so their addresses do not depend on stage 2):
`WotsMerkleVerifier`, `VexFactory`, `MlDsa65Verifier` (its constructor also deploys the ML-DSA key factory,
about 7.3M gas, one transaction, well under the 16,777,216 per-transaction cap) and `VexFactoryV2` (about 1.9M gas).
Use `--slow` if the RPC rate-limits. The deployment JSON keeps the stage-1 fields (`verifier`, `factory`, code hashes)
and adds `mlDsaVerifier`, `factoryV2` and their code hashes.

Never paste the key in chat and never commit it.

# Mainnet deploy: seven networks (owner steps)

The contracts have no admin, owner, proxy or upgrade path: a bug found after a mainnet deploy cannot be fixed
in place, and funds in affected vaults can be lost for good.

The owner decided on 2026-12-08 to deploy to these mainnets **without an audit**. The app warns on each of them
that it uses real funds and the contracts are not audited, and the docs name each only with its
"(mainnet, not audited)" label (`NETWORKS` in `scripts/render-proof.mjs`, checked by `app/test/proof.test.mjs`).
An independent audit of `src/` (including the vendored ML-DSA verifier in `src/vendor/mldsa`) is still advised;
keep the label until one is finished and its findings are fixed.

| Network | Chain ID | RPC in `.env.example` | Gas coin | Deploy cost (dry run, 2026-12-08) |
|---|---|---|---|---|
| Robinhood Chain | 4663 | `RPC_4663` | ETH | about 0.00073 ETH |
| Ethereum | 1 | `RPC_1` | ETH | about 0.0069 ETH (gas price moves a lot) |
| Base | 8453 | `RPC_8453` | ETH | about 0.00018 ETH, plus the L1 data fee |
| Arbitrum One | 42161 | `RPC_42161` | ETH | about 0.00072 ETH |
| Optimism | 10 | `RPC_10` | ETH | well under 0.0001 ETH, plus the L1 data fee |
| BNB Chain | 56 | `RPC_56` | BNB | about 0.0009 BNB |
| Polygon | 137 | `RPC_137` | POL | about 10.2 POL (use `polygon.drpc.org`: publicnode refuses receipts) |

Each deploy is four transactions and about 17.7M to 18M gas in all. All seven dry runs passed on 2026-12-08 (EVM
version prague; the largest transaction, the ML-DSA verifier with its key factory, is about 7.3M gas). V2 vault
actions cost about 3.8M gas each and registering a main key about 13.9M gas once, which is cheap on the L2s,
BNB Chain and Polygon but can be expensive on Ethereum when its gas price is high.

**Same addresses on every chain.** Deploy from a brand-new wallet that has never sent a transaction on any of
these chains: the four contracts then get the same addresses everywhere (they depend only on the deployer and
its nonce). Never send any other transaction from that wallet on a chain before deploying there.

Before deploying:

1. The testnet deploy above has been done and every flow has been tried there with throwaway funds: create
   (V2 and stage 1), deposit, withdraw, rotate, migrate, recovery (propose, cancel, finalize after 48 h),
   guardians, daily key, agents, sentinel freeze and unfreeze.
2. The working tree is clean and `forge test` and `node --test chain/app/test/` pass on the commit you deploy.
3. `forge clean && forge build`, then `export DEPLOY_COMMIT=$(git rev-parse --short HEAD)`.

For each network (`<id>` from the table):

1. Dry run first (no `--broadcast`): `forge script script/Deploy.s.sol --rpc-url $RPC_<id> --sender <deployer>`.
   It prints the gas and the coin needed; fund the wallet with some margin. A dry run also writes
   `deployments/<id>.json`: **delete it afterwards**, or the docs and tests treat the network as deployed.
2. Deploy, signing in one of two ways:
   - in a browser wallet (no key in any file): `forge script script/Deploy.s.sol --rpc-url $RPC_<id> --broadcast
     --slow --browser --browser-port 9545`, open http://localhost:9545 at once, connect, approve the four
     transactions; or
   - with `DEPLOYER_KEY` in `chain/.env` (`set -a && source .env && set +a`): the same command without
     `--browser --browser-port 9545`.
3. `node chain/scripts/check-deployment.mjs $RPC_<id>` (from the repo root). Do not go on if it fails.
4. `node chain/scripts/live-proof.mjs $RPC_<id>` (needs a local anvil with the reference deployment, see
   `chain/README.md`): a fresh ML-DSA-65 signature must verify on the deployed verifier and a simulated create
   must land at the predicted address. It sends nothing to the network.

Then fill the addresses into the app (every network entry, its RPC and the CSP are already in place):

1. Copy `factory`, `verifier`, `factoryV2` and `mlDsaVerifier` from `deployments/<id>.json` into the `<id>`
   entry of `CHAINS` in `app/config.js` (they are `null` until then).
2. Run `node chain/scripts/render-proof.mjs` (refreshes both READMEs and the app's Docs tab), then
   `node --test chain/app/test/` until it passes.
3. Commit `deployments/<id>.json`, `app/config.js` and the rendered files together.
