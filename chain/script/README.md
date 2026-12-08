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

# Mainnet deploy: Robinhood Chain (chain ID 4663, owner steps)

The contracts have no admin, owner, proxy or upgrade path: a bug found after a mainnet deploy cannot be fixed
in place, and funds in affected vaults can be lost for good.

The owner decided on 2026-12-08 to deploy to Robinhood Chain mainnet **without an audit**. The app warns on that
network that it uses real funds and the contracts are not audited, and the docs name it only as
"Robinhood Chain (mainnet, not audited)" (`NETWORKS` in `scripts/render-proof.mjs`, checked by
`app/test/proof.test.mjs`). An independent audit of `src/` (including the vendored ML-DSA verifier in
`src/vendor/mldsa`) is still advised; keep the "not audited" label until one is finished and its findings are fixed.

Before deploying:

1. The testnet deploy above has been done and every flow has been tried there with throwaway funds: create
   (V2 and stage 1), deposit, withdraw, rotate, migrate, recovery (propose, cancel, finalize after 48 h),
   guardians, daily key, agents, sentinel freeze and unfreeze.
2. The working tree is clean and `forge test` and `node --test chain/app/test/` pass on the commit you deploy.

Deploy, same as the testnet steps (clean build, `.env` loaded, `DEPLOY_COMMIT` set) but with a new wallet funded
with real ETH on Robinhood Chain and `RPC_4663` from `.env.example`:

1. Dry run first (no `--broadcast`): `forge script script/Deploy.s.sol --rpc-url $RPC_4663`. It prints the gas
   for the whole deploy (about 17.2M gas on other EVM chains); fund the wallet for that at the current gas price
   with some margin. A dry run also writes `deployments/4663.json`: **delete it afterwards**, or the docs and
   tests treat the network as deployed.
2. `forge script script/Deploy.s.sol --rpc-url $RPC_4663 --broadcast --slow`
3. `node chain/scripts/check-deployment.mjs $RPC_4663` (from the repo root). Do not go on if it fails.
4. `node chain/scripts/live-proof.mjs $RPC_4663` (needs a local anvil with the reference deployment, see
   `chain/README.md`): a fresh ML-DSA-65 signature must verify on the deployed verifier and a simulated create
   must land at the predicted address. It sends nothing to mainnet.

Then fill the addresses into the app (the network entry, its RPC and the CSP are already in place):

1. Copy `factory`, `verifier`, `factoryV2` and `mlDsaVerifier` from `deployments/4663.json` into the `4663`
   entry of `CHAINS` in `app/config.js` (they are `null` until then).
2. Run `node chain/scripts/render-proof.mjs` (refreshes both READMEs and the app's Docs tab), then
   `node --test chain/app/test/` until it passes.
3. Commit `deployments/4663.json`, `app/config.js` and the rendered files together.
