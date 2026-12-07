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

# Mainnet deploy (owner steps, only after the gates below)

The contracts have no admin, owner, proxy or upgrade path: a bug found after a mainnet deploy cannot be fixed
in place, and funds in affected vaults can be lost for good. Do not deploy to a mainnet before all of these hold:

1. The testnet deploy above has been done on at least one testnet and every flow has been tried there with
   throwaway funds: create (V2 and stage 1), deposit, withdraw, rotate, migrate, recovery (propose, cancel,
   finalize after 48 h), guardians, daily key, agents, sentinel freeze and unfreeze.
2. An independent audit of `src/` (including the vendored ML-DSA verifier in `src/vendor/mldsa`) is finished and
   its findings are fixed, and the deploy is built from the audited commit.
3. The "testnet only" label (`LABEL` in `scripts/render-proof.mjs`), the warnings in the app and on the landing
   page, and the "no mainnet claims" test in `app/test/proof.test.mjs` have been updated on purpose to say what
   the audit does and does not cover.

Deploy, same as the testnet steps but with a new wallet funded with real ETH and the mainnet RPC:

- Base (chain ID 8453): `forge script script/Deploy.s.sol --rpc-url $RPC_8453 --broadcast --slow`
- Run `node chain/scripts/check-deployment.mjs $RPC_8453` and do not go on if it fails.

A dry run (`forge script script/Deploy.s.sol --rpc-url $RPC_8453`, without `--broadcast`) on 2026-12-07 used
17,186,745 gas for the whole deploy, about 0.00036 ETH at the Base gas price that day. Gas prices change; run the
dry run again before deploying. A dry run also writes `deployments/8453.json`: delete it afterwards.

Then wire the network into the app:

1. Add an entry for the chain ID to `CHAINS` in `app/config.js` with the four addresses from
   `deployments/<chainId>.json`, and an RPC that is not already in `SCAN_RPCS`.
2. Add that RPC to the CSP `connect-src` in `app/index.html`.
3. Add the network to `NETWORKS` in `scripts/render-proof.mjs`, run `node chain/scripts/render-proof.mjs`,
   and run `node --test chain/app/test/` until it passes.
